use core::panic;
use fslock::LockFile;
use std::env;
#[cfg(feature = "bindgen")]
use std::ffi::OsString;
use std::fs;
use std::io;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use crate::config::Config;
#[cfg(feature = "prefix-symbols")]
use crate::prefix::prefix_symbols;
#[cfg(feature = "bindgen")]
use crate::prefix::PrefixCallback;

mod config;
mod patch;
#[cfg(feature = "bindgen")]
mod prefix;

fn should_use_cmake_cross_compilation(config: &Config) -> bool {
    if config.host == config.target {
        return false;
    }
    match config.target_os.as_str() {
        "macos" | "ios" => {
            // Cross-compiling for Apple platforms on macOS is supported using the normal Xcode
            // tools, along with the settings from `cmake_params_apple`.
            !config.host.ends_with("-darwin")
        }
        _ => true,
    }
}

// Android NDK >= 19.
const CMAKE_PARAMS_ANDROID_NDK: &[(&str, &[(&str, &str)])] = &[
    ("aarch64", &[("ANDROID_ABI", "arm64-v8a")]),
    ("arm", &[("ANDROID_ABI", "armeabi-v7a")]),
    ("x86", &[("ANDROID_ABI", "x86")]),
    ("x86_64", &[("ANDROID_ABI", "x86_64")]),
];

fn cmake_params_android(config: &Config) -> &'static [(&'static str, &'static str)] {
    for (android_arch, params) in CMAKE_PARAMS_ANDROID_NDK {
        if *android_arch == config.target_arch {
            return params;
        }
    }
    &[]
}

const CMAKE_PARAMS_APPLE: &[(&str, &[(&str, &str)])] = &[
    // iOS
    (
        "aarch64-apple-ios",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "arm64"),
            ("CMAKE_OSX_SYSROOT", "iphoneos"),
            ("CMAKE_MACOSX_BUNDLE", "OFF"),
        ],
    ),
    (
        "aarch64-apple-ios-sim",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "arm64"),
            ("CMAKE_OSX_SYSROOT", "iphonesimulator"),
            ("CMAKE_MACOSX_BUNDLE", "OFF"),
        ],
    ),
    (
        "x86_64-apple-ios",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "x86_64"),
            ("CMAKE_OSX_SYSROOT", "iphonesimulator"),
            ("CMAKE_MACOSX_BUNDLE", "OFF"),
        ],
    ),
    // macOS
    (
        "aarch64-apple-darwin",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "arm64"),
            ("CMAKE_OSX_SYSROOT", "macosx"),
        ],
    ),
    (
        "x86_64-apple-darwin",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "x86_64"),
            ("CMAKE_OSX_SYSROOT", "macosx"),
        ],
    ),
];

fn cmake_params_apple(config: &Config) -> &'static [(&'static str, &'static str)] {
    for (next_target, params) in CMAKE_PARAMS_APPLE {
        if *next_target == config.target {
            return params;
        }
    }
    &[]
}

#[cfg(feature = "bindgen")]
fn get_apple_sdk_name(config: &Config) -> &'static str {
    for (name, value) in cmake_params_apple(config) {
        if *name == "CMAKE_OSX_SYSROOT" {
            return value;
        }
    }

    panic!(
        "cannot find SDK for {} in CMAKE_PARAMS_APPLE",
        config.target
    );
}

/// Returns an absolute path to the BoringSSL source.
fn get_boringssl_source_path(config: &Config) -> &Path {
    static SOURCE_PATH: OnceLock<PathBuf> = OnceLock::new();

    SOURCE_PATH.get_or_init(|| {
        if let Some(src_path) = &config.env.source_path {
            if !src_path.exists() {
                println!(
                    "cargo:warning=boringssl source path doesn't exist: {}",
                    src_path.display()
                );
            }
            return src_path.into();
        }

        let submodule_dir = "boringssl";

        let src_path = config.out_dir.join(submodule_dir);

        let submodule_path = config.manifest_dir.join("deps").join(submodule_dir);

        if !submodule_path.join("CMakeLists.txt").exists() {
            println!("cargo:warning=fetching boringssl git submodule");

            run_command(
                Command::new("git")
                    .args(["submodule", "update", "--init", "--recursive"])
                    .arg(&submodule_path),
            )
            .expect("git submodule update");
        }

        let _ = fs::remove_dir_all(&src_path);
        copy_boringssl_sources(&submodule_path, &src_path)
            .inspect_err(|_| {
                let _ = fs::remove_dir_all(&config.out_dir);
            })
            .expect("copying failed. Try running `cargo clean`");

        // NOTE: .git can be both file and dir, depening on whether it was copied from a submodule
        // or created by the patches code.
        let src_git_path = src_path.join(".git");
        let _ = fs::remove_file(&src_git_path);
        let _ = fs::remove_dir_all(&src_git_path);

        src_path
    })
}

/// Whether a file of the BoringSSL tree is needed to build it and to apply the patches; the rest
/// (test vectors, fuzz corpora, Wycheproof) is about 140 MB that is not copied.
fn is_build_source(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    if rel.starts_with("third_party/googletest/") || rel.starts_with("third_party/wycheproof") {
        return false;
    }
    if matches!(
        rel,
        "build.json"
            | "LICENSE"
            | "crypto/obj/obj_mac.num"
            | "crypto/obj/objects.txt"
            | "util/go_tests.txt"
    ) || rel.starts_with("gen/")
        || (rel.starts_with("crypto/err/") && name.ends_with(".errordata"))
    {
        return true;
    }
    matches!(name, "go.mod" | "go.sum" | "CMakeLists.txt")
        || matches!(
            name.rsplit_once('.').map(|(_, ext)| ext),
            Some("c" | "h" | "S" | "inc" | "asm" | "pl" | "go" | "cmake" | "bzl" | "cc")
        )
}

fn copy_boringssl_sources(from: &Path, to: &Path) -> io::Result<()> {
    fn walk(root: &Path, dir: &Path, to: &Path) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if entry.file_type()?.is_dir() {
                if rel != ".git" {
                    walk(root, &path, to)?;
                }
            } else if is_build_source(&rel) {
                let dest = to.join(&rel);
                fs::create_dir_all(dest.parent().unwrap())?;
                fs::copy(&path, &dest)?;
            }
        }
        Ok(())
    }
    walk(from, from, to)
}

/// Returns the platform-specific output path for lib.
///
/// MSVC generator on Windows place static libs in a target sub-folder,
/// so adjust library location based on platform and build target.
/// See issue: <https://github.com/alexcrichton/cmake-rs/issues/18>
fn msvc_lib_subdir(config: &Config) -> Option<&'static str> {
    if config.target.ends_with("-msvc") {
        // Code under this branch should match the logic in cmake-rs
        let debug_env_var = config
            .env
            .debug
            .as_ref()
            .expect("DEBUG variable not defined in env");

        let deb_info = match debug_env_var.to_str() {
            Some("false") => false,
            Some("true") => true,
            _ => panic!("Unknown DEBUG={debug_env_var:?} env var."),
        };

        let opt_env_var = config
            .env
            .opt_level
            .as_ref()
            .expect("OPT_LEVEL variable not defined in env");

        let subdir = match opt_env_var.to_str() {
            Some("0") => "Debug",
            Some("1" | "2" | "3") => {
                if deb_info {
                    "RelWithDebInfo"
                } else {
                    "Release"
                }
            }
            Some("s" | "z") => "MinSizeRel",
            _ => panic!("Unknown OPT_LEVEL={opt_env_var:?} env var."),
        };

        Some(subdir)
    } else {
        None
    }
}

/// Whether the target is x86_64 Windows with the GNU toolchain (MinGW, which R uses). BoringSSL
/// assembles NASM there as for MSVC, and the linker takes NASM's win64 objects; 32-bit MinGW does
/// not link its x86 output.
fn is_mingw_x86_64(config: &Config) -> bool {
    config.target_os == "windows" && config.target_env == "gnu" && config.target_arch == "x86_64"
}

/// Chooses how a Windows build with MSVC, or with MinGW on x86_64, assembles BoringSSL's
/// assembly.
///
/// On x86 and x86_64 BoringSSL uses NASM, and its CMakeLists.txt fails without it. Pass the
/// assembler found where CMake itself looks, so that its choice is visible here. Without NASM,
/// fail an MSVC build the way upstream does, unless `BORING_BSSL_NO_ASM` opts into building
/// without assembly instead: AES-GCM and SHA-2 are then many times slower. A MinGW build without
/// NASM builds without assembly, with a warning, as packages built from source on a user's
/// machine (R's) must not fail for it. On other architectures the assembly is in GNU syntax,
/// which clang-cl assembles but MSVC does not.
fn configure_windows_asm(config: &Config, cmake: &mut cmake::Config) {
    match config.target_arch.as_str() {
        "x86_64" | "x86" => match find_nasm(config) {
            Some(nasm) => {
                cmake.define("CMAKE_ASM_NASM_COMPILER", nasm);
            }
            None if config.env.no_asm || config.target_env == "gnu" => {
                println!(
                    "cargo:warning=NASM not found: building BoringSSL without assembly, which \
                     makes AES-GCM and SHA-2 many times slower. Install NASM \
                     (https://www.nasm.us/) or set CMAKE_ASM_NASM_COMPILER to nasm.exe, then \
                     run cargo clean -p btls-sys."
                );
                cmake.define("OPENSSL_NO_ASM", "YES");
            }
            None => {
                panic!(
                    "NASM not found: BoringSSL's CMakeLists.txt requires it to assemble AES-GCM \
                     and SHA-2 on Windows x86/x86_64. Install NASM (https://www.nasm.us/) or set \
                     CMAKE_ASM_NASM_COMPILER to nasm.exe. To build without assembly instead (much \
                     slower AES-GCM/SHA-2), set BORING_BSSL_NO_ASM."
                );
            }
        },
        _ => {
            let clang = config
                .env
                .cc
                .as_ref()
                .is_some_and(|cc| cc.to_string_lossy().contains("clang"));
            if !clang {
                cmake.define("OPENSSL_NO_ASM", "YES");
            }
        }
    }
}

/// NASM from `CMAKE_ASM_NASM_COMPILER`, on the `PATH`, or in the directories CMake searches.
fn find_nasm(config: &Config) -> Option<PathBuf> {
    if let Some(nasm) = &config.env.nasm {
        return Some(nasm.clone());
    }
    let path_dirs = env::var_os("PATH")
        .map(|path| env::split_paths(&path).collect::<Vec<_>>())
        .unwrap_or_default();
    // As CMakeDetermineASM_NASMCompiler.cmake.
    let install_dirs = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
        .into_iter()
        .filter_map(env::var_os)
        .map(|dir| PathBuf::from(dir).join("NASM"));
    path_dirs
        .into_iter()
        .chain(install_dirs)
        .map(|dir| dir.join("nasm.exe"))
        .find(|nasm| nasm.is_file())
}

/// Sets the per-configuration compiler flags of an MSVC build to CMake's defaults.
///
/// When it picks the Visual Studio generator itself, cmake-rs sets `CMAKE_<LANG>_FLAGS_<CONFIG>`
/// of the build type to the flags of the `cc` crate without their optimization flags, so every
/// configuration, Release included, would compile at MSVC's default /Od
/// (<https://github.com/rust-lang/cmake-rs/issues/240>). It leaves these variables alone once
/// they are defined. Debug is built without debug information; RelWithDebInfo keeps it in the
/// objects (/Z7 rather than CMake's /Zi), so that it ends up in the static libraries.
fn set_msvc_config_flags(cmake: &mut cmake::Config) {
    const FLAGS: [(&str, &str); 4] = [
        ("DEBUG", "/Ob0 /Od"),
        ("RELEASE", "/O2 /Ob2 /DNDEBUG"),
        ("MINSIZEREL", "/O1 /Ob1 /DNDEBUG"),
        ("RELWITHDEBINFO", "/Z7 /O2 /Ob1 /DNDEBUG"),
    ];
    for lang in ["C", "CXX"] {
        for (build_type, flags) in FLAGS {
            cmake.define(format!("CMAKE_{lang}_FLAGS_{build_type}"), flags);
        }
    }
}

/// Returns a new `cmake::Config` for building BoringSSL.
///
/// It will add platform-specific parameters if needed.
fn get_boringssl_cmake_config(config: &Config) -> cmake::Config {
    let src_path = get_boringssl_source_path(config);
    let mut boringssl_cmake = cmake::Config::new(src_path);
    // Only the ssl and crypto libraries are built: no tests or benchmarks to configure.
    boringssl_cmake.define("BUILD_TESTING", "OFF");

    if config.env.cmake_toolchain_file.is_some() {
        return boringssl_cmake;
    }

    if config.target_os == "windows" {
        // Explicitly use the non-debug CRT.
        // This is required now because newest BoringSSL requires CMake 3.22 which
        // uses the new logic with CMAKE_MSVC_RUNTIME_LIBRARY introduced in CMake 3.15.
        // https://github.com/rust-lang/cmake-rs/pull/30#issuecomment-2969758499
        if config.target_features.iter().any(|f| f == "crt-static") {
            boringssl_cmake.define("CMAKE_MSVC_RUNTIME_LIBRARY", "MultiThreaded");
        } else {
            boringssl_cmake.define("CMAKE_MSVC_RUNTIME_LIBRARY", "MultiThreadedDLL");
        }

        if config.target_env == "msvc" {
            set_msvc_config_flags(&mut boringssl_cmake);
        }
    }

    if config.host == config.target {
        if (config.target_os == "windows" && config.target_env == "msvc") || is_mingw_x86_64(config)
        {
            configure_windows_asm(config, &mut boringssl_cmake);
        }
        return boringssl_cmake;
    }

    if should_use_cmake_cross_compilation(config) {
        boringssl_cmake
            .define("CMAKE_CROSSCOMPILING", "true")
            .define("CMAKE_C_COMPILER_TARGET", &config.target)
            .define("CMAKE_CXX_COMPILER_TARGET", &config.target)
            .define("CMAKE_ASM_COMPILER_TARGET", &config.target);
    }

    if !config.features.fips {
        if let Some(cc) = &config.env.cc {
            boringssl_cmake.define("CMAKE_C_COMPILER", cc);
        }
        if let Some(cxx) = &config.env.cxx {
            boringssl_cmake.define("CMAKE_CXX_COMPILER", cxx);
        }
    }

    if let Some(sysroot) = &config.env.sysroot {
        boringssl_cmake.define("CMAKE_SYSROOT", sysroot);
    }

    if let Some(toolchain) = &config.env.compiler_external_toolchain {
        boringssl_cmake
            .define("CMAKE_C_COMPILER_EXTERNAL_TOOLCHAIN", toolchain)
            .define("CMAKE_CXX_COMPILER_EXTERNAL_TOOLCHAIN", toolchain)
            .define("CMAKE_ASM_COMPILER_EXTERNAL_TOOLCHAIN", toolchain);
    }

    // Add platform-specific parameters for cross-compilation.
    match &*config.target_os {
        "android" => {
            // We need ANDROID_NDK_HOME to be set properly.
            let android_ndk_home = config
                .env
                .android_ndk_home
                .as_ref()
                .expect("Please set ANDROID_NDK_HOME for Android build");
            for (name, value) in cmake_params_android(config) {
                eprintln!("android arch={} add {}={}", config.target_arch, name, value);
                boringssl_cmake.define(name, value);
            }
            let toolchain_file = android_ndk_home.join("build/cmake/android.toolchain.cmake");
            let toolchain_file = toolchain_file.to_str().unwrap();
            eprintln!("android toolchain={toolchain_file}");
            boringssl_cmake.define("CMAKE_TOOLCHAIN_FILE", toolchain_file);

            // 21 is the minimum level tested. You can give higher value.
            boringssl_cmake.define("CMAKE_SYSTEM_VERSION", "21");
            boringssl_cmake.define("CMAKE_ANDROID_STL_TYPE", "c++_shared");
        }

        "macos" => {
            for (name, value) in cmake_params_apple(config) {
                eprintln!("macos arch={} add {}={}", config.target_arch, name, value);
                boringssl_cmake.define(name, value);
            }
        }

        "ios" => {
            for (name, value) in cmake_params_apple(config) {
                eprintln!("ios arch={} add {}={}", config.target_arch, name, value);
                boringssl_cmake.define(name, value);
            }

            // Bitcode is always on.
            let bitcode_cflag = "-fembed-bitcode";

            // Hack for Xcode 10.1.
            let target_cflag = if config.target_arch == "x86_64" {
                "-target x86_64-apple-ios-simulator"
            } else {
                ""
            };

            let cflag = format!("{bitcode_cflag} {target_cflag}");
            boringssl_cmake.define("CMAKE_ASM_FLAGS", &cflag);
            boringssl_cmake.cflag(&cflag);
        }

        "windows" if config.host.contains("windows") && is_mingw_x86_64(config) => {
            // An MSVC host building for MinGW, as rustup's default toolchain does for R.
            configure_windows_asm(config, &mut boringssl_cmake);
        }

        "windows" if config.host.contains("windows") => {
            // BoringSSL's CMakeLists.txt isn't set up for cross-compiling using Visual Studio.
            // Disable assembly support so that it at least builds.
            boringssl_cmake.define("OPENSSL_NO_ASM", "YES");
        }

        "linux" => match &*config.target_arch {
            "x86" => {
                boringssl_cmake.define(
                    "CMAKE_TOOLCHAIN_FILE",
                    // `src_path` can be a path relative to the manifest dir, but
                    // cmake hates that.
                    config
                        .manifest_dir
                        .join(src_path)
                        .join("util/32-bit-toolchain.cmake")
                        .as_os_str(),
                );
            }
            "aarch64" => {
                boringssl_cmake.define(
                    "CMAKE_TOOLCHAIN_FILE",
                    config
                        .manifest_dir
                        .join("cmake/aarch64-linux.cmake")
                        .as_os_str(),
                );
            }
            "arm" => {
                boringssl_cmake.define(
                    "CMAKE_TOOLCHAIN_FILE",
                    config
                        .manifest_dir
                        .join("cmake/armv7-linux.cmake")
                        .as_os_str(),
                );
            }
            _ => {
                println!(
                    "cargo:warning=no toolchain file configured by btls-sys for {}",
                    config.target
                );
            }
        },

        _ => {}
    }

    boringssl_cmake
}

#[cfg(feature = "bindgen")]
fn pick_best_android_ndk_toolchain(toolchains_dir: &Path) -> std::io::Result<OsString> {
    let toolchains = std::fs::read_dir(toolchains_dir)?.collect::<Result<Vec<_>, _>>()?;
    // First look for one of the toolchains that Google has documented.
    // https://developer.android.com/ndk/guides/other_build_systems
    for known_toolchain in ["linux-x86_64", "darwin-x86_64", "windows-x86_64"] {
        if let Some(toolchain) = toolchains
            .iter()
            .find(|entry| entry.file_name() == known_toolchain)
        {
            return Ok(toolchain.file_name());
        }
    }
    // Then fall back to any subdirectory, in case Google has added support for a new host.
    // (Maybe there's a linux-aarch64 toolchain now.)
    if let Some(toolchain) = toolchains
        .into_iter()
        .find(|entry| entry.file_type().map(|ty| ty.is_dir()).unwrap_or(false))
    {
        return Ok(toolchain.file_name());
    }
    // Finally give up.
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "no subdirectories at given path",
    ))
}

#[cfg(feature = "bindgen")]
fn get_extra_clang_args_for_bindgen(config: &Config) -> Vec<String> {
    let mut params = Vec::new();

    // Add platform-specific parameters.
    match &*config.target_os {
        "ios" | "macos" => {
            // When cross-compiling for Apple targets, tell bindgen to use SDK sysroot,
            // and *don't* use system headers of the host macOS.
            let sdk = get_apple_sdk_name(config);
            match run_command(Command::new("xcrun").args(["--show-sdk-path", "--sdk", sdk])) {
                Ok(output) => {
                    let sysroot = std::str::from_utf8(&output.stdout).expect("xcrun output");
                    params.push("-isysroot".to_string());
                    // There is typically a newline at the end which confuses clang.
                    params.push(sysroot.trim_end().to_string());
                }
                Err(e) => {
                    println!("cargo:warning={e}");
                    // Uh... let's try anyway, I guess?
                }
            }
        }
        "android" => {
            let mut android_sysroot = config
                .env
                .android_ndk_home
                .clone()
                .expect("Please set ANDROID_NDK_HOME for Android build");

            android_sysroot.extend(["toolchains", "llvm", "prebuilt"]);

            match pick_best_android_ndk_toolchain(&android_sysroot) {
                Ok(toolchain) => {
                    android_sysroot.push(toolchain);
                    android_sysroot.push("sysroot");
                    params.push("--sysroot".to_string());
                    params.push(android_sysroot.into_os_string().into_string().unwrap());
                }
                Err(e) => {
                    println!("cargo:warning=failed to find prebuilt Android NDK toolchain for bindgen: {e}");
                    // Uh... let's try anyway, I guess?
                }
            }
        }
        _ => {}
    }

    params
}

fn ensure_patches_applied(config: &Config) -> io::Result<()> {
    if config.env.assume_patched || config.env.path.is_some() {
        println!(
            "cargo:warning=skipping git patches application, provided\
            native BoringSSL is expected to have the patches included"
        );
        return Ok(());
    } else if config.env.source_path.is_some()
        && (config.features.rpk || config.features.underscore_wildcards)
    {
        panic!(
            "BORING_BSSL_ASSUME_PATCHED must be set when setting
               BORING_BSSL_SOURCE_PATH and using any of the following
               features: rpk, underscore-wildcards"
        );
    }

    let mut lock_file = LockFile::open(&config.out_dir.join(".patch_lock"))?;
    lock_file.lock()?;

    println!("cargo:warning=applying post quantum crypto patch to boringssl");
    apply_patch(config, "boring-pq.patch")?;

    println!("cargo:warning=applying patch to boringssl");
    apply_patch(config, "boringssl.patch")?;

    // The patches from here to delegated-credential-prefs.patch are stacked: each applies on
    // top of the ones before it, in this order, and several change the same files (ssl.h,
    // extensions.cc, internal.h, ssl_lib.cc, ssl_privkey.cc; their `index` lines chain). When one
    // of them is dropped or the BoringSSL submodule moves, regenerate the ones after it on the new
    // tree, in this order.
    println!("cargo:warning=applying ML-DSA verify prefs patch to boringssl");
    apply_patch(config, "mldsa-verify-prefs.patch")?;

    println!("cargo:warning=applying signature_algorithms GREASE patch to boringssl");
    apply_patch(config, "grease-sigalgs.patch")?;

    println!("cargo:warning=applying TLS 1.3 legacy extensions patch to boringssl");
    apply_patch(config, "tls13-legacy-extensions.patch")?;

    println!("cargo:warning=applying extension order tail patch to boringssl");
    apply_patch(config, "extension-order-tail.patch")?;

    println!("cargo:warning=applying ECH GREASE parameters patch to boringssl");
    apply_patch(config, "ech-grease-params.patch")?;

    println!("cargo:warning=applying verify cert store getters patch to boringssl");
    apply_patch(config, "verify-cert-store-getters.patch")?;

    println!("cargo:warning=applying QUIC ECH outer transport params patch to boringssl");
    apply_patch(config, "quic-ech-outer-transport-params.patch")?;

    println!("cargo:warning=applying F5 padding patch to boringssl");
    apply_patch(config, "f5-padding.patch")?;

    println!("cargo:warning=applying record size limit patch to boringssl");
    apply_patch(config, "record-size-limit.patch")?;

    println!("cargo:warning=applying delegated credentials patch to boringssl");
    apply_patch(config, "delegated-credentials.patch")?;

    println!("cargo:warning=applying delegated credential prefs patch to boringssl");
    apply_patch(config, "delegated-credential-prefs.patch")?;

    println!("cargo:warning=applying loongarch patch to boringssl");
    apply_patch(config, "boringssl-loongarch.patch")?;

    println!("cargo:warning=applying store subject lookup patch to boringssl");
    apply_patch(config, "store-subject-lookup.patch")?;

    if config.features.underscore_wildcards {
        println!("cargo:warning=applying underscore wildcards patch to boringssl");
        apply_patch(config, "underscore-wildcards.patch")?;
    }

    Ok(())
}

/// Applies `patches/<patch_name>` to the copied BoringSSL source, without git.
fn apply_patch(config: &Config, patch_name: &str) -> io::Result<()> {
    let src_path = get_boringssl_source_path(config);
    let patch_path = config.manifest_dir.join("patches").join(patch_name);
    let text = fs::read_to_string(&patch_path)?;
    // non-bazel versions of BoringSSL have no src/ dir
    let strip = if config.is_bazel { 2 } else { 1 };
    patch::apply(src_path, &text, strip)
        .map_err(|e| io::Error::new(e.kind(), format!("{patch_name}: {e}")))
}

fn run_command(command: &mut Command) -> io::Result<Output> {
    let out = command.output().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "can't run {}: {e}\n{command:?} failed",
                command.get_program().to_string_lossy(),
            ),
        )
    })?;

    std::io::stderr().write_all(&out.stderr)?;
    std::io::stdout().write_all(&out.stdout)?;

    if !out.status.success() {
        let err = match out.status.code() {
            Some(code) => format!("{command:?} exited with status: {code}"),
            None => format!("{command:?} was terminated by signal"),
        };

        return Err(io::Error::other(err));
    }

    Ok(out)
}

fn build_boringssl_or_get_prebuilt(config: &Config) -> &Path {
    static BUILD_SOURCE_PATH: OnceLock<PathBuf> = OnceLock::new();

    BUILD_SOURCE_PATH.get_or_init(|| {
        if let Some(path) = &config.env.path {
            if !path.exists() {
                println!("cargo:warning=built path doesn't exist: {}", path.display());
            }
            return path.into();
        }

        let mut cfg = get_boringssl_cmake_config(config);

        let num_jobs = std::env::var("NUM_JOBS").ok().or_else(|| {
            std::thread::available_parallelism()
                .ok()
                .map(|t| t.to_string())
        });
        if let Some(num_jobs) = num_jobs {
            cfg.env("CMAKE_BUILD_PARALLEL_LEVEL", num_jobs);
        }

        if config.features.fips {
            cfg.define("CMAKE_C_COMPILER", "clang")
                .define("CMAKE_CXX_COMPILER", "clang++")
                .define("CMAKE_ASM_COMPILER", "clang")
                .define("FIPS", "1");
        }

        if config.features.prefix_symbols {
            cfg.define("CMAKE_POSITION_INDEPENDENT_CODE", "ON");
        }

        // `ssl` links `crypto`, so one build of it makes both libraries.
        let path = cfg.build_target("ssl").build();
        let build_dir = path.join("build");
        if build_dir.exists() {
            build_dir
        } else {
            path
        }
    })
}

fn get_cpp_runtime_lib(config: &Config) -> Option<String> {
    if let Some(ref cpp_lib) = config.env.cpp_runtime_lib {
        return cpp_lib.clone().into_string().ok();
    }

    match &*config.target_os {
        "macos" | "ios" | "freebsd" | "openbsd" | "android" => Some("c++".into()),
        _ if config.unix || config.target_env == "gnu" => Some("stdc++".into()),
        // TODO(rmehra): figure out how to do this for windows
        _ => None,
    }
}

fn main() {
    println!("cargo:rerun-if-changed=patches");

    let config = Config::from_env();
    ensure_patches_applied(&config).unwrap();
    if !config.env.docs_rs {
        emit_link_directives(&config);
    }

    #[cfg(feature = "prefix-symbols")]
    if config.features.prefix_symbols {
        match config.target_os.as_str() {
            "macos" | "ios" | "windows" => {
                println!(
                    "cargo:warning=The `prefix_symbols` feature is not supported on macOS/iOS or Windows targets. Skipping symbol prefixing."
                );
            }
            _ => {
                // Symbol prefixing requires the 'nm' tool which is not available in the docs.rs
                // build environment. When building documentation, symbol prefixing is skipped.
                // For regular builds, this operation is costly and only performed when necessary.
                if !config.env.docs_rs {
                    prefix_symbols(&config)
                }
            }
        }
    }
    generate_bindings(&config);
}

fn emit_link_directives(config: &Config) {
    let bssl_dir = build_boringssl_or_get_prebuilt(config);
    let msvc_lib_subdir = msvc_lib_subdir(config);

    let subdirs =
        if config.is_bazel || (config.features.is_fips_like() && config.env.path.is_some()) {
            &["lib"][..]
        } else {
            &["lib", "crypto", "ssl", ""][..]
        };

    for subdir in subdirs {
        let dir = bssl_dir.join(subdir);
        let dir = msvc_lib_subdir
            .map(|s| dir.join(s))
            .filter(|d| d.exists())
            .unwrap_or(dir);
        println!("cargo:rustc-link-search=native={}", dir.display());
    }

    if let Some(cpp_lib) = get_cpp_runtime_lib(config) {
        println!("cargo:rustc-link-lib={cpp_lib}");
    }
    println!("cargo:rustc-link-lib=static=crypto");
    println!("cargo:rustc-link-lib=static=ssl");

    if config.target_os == "windows" {
        // Rust 1.87.0 compat - https://github.com/rust-lang/rust/pull/138233
        println!("cargo:rustc-link-lib=advapi32");
    }
}

#[cfg(feature = "bindgen")]
fn check_include_path(path: PathBuf) -> Result<PathBuf, String> {
    if path.join("openssl").join("x509v3.h").exists() {
        Ok(path)
    } else {
        Err(format!(
            "Include path {} {}",
            path.display(),
            if !path.exists() {
                "does not exist"
            } else {
                "does not have expected openssl/x509v3.h"
            }
        ))
    }
}

/// Bindings generated beforehand for the target (`bindings/<target>.rs`), which spare the build
/// libclang: for the bundled BoringSSL with its patches, without features that change its headers.
fn prebuilt_bindings(config: &Config) -> Option<PathBuf> {
    let env = &config.env;
    let features = &config.features;
    if env.write_bindings.is_some()
        || env.path.is_some()
        || env.include_path.is_some()
        || env.source_path.is_some()
        || features.fips
        || features.underscore_wildcards
        || features.prefix_symbols
    {
        return None;
    }
    let path = config
        .manifest_dir
        .join("bindings")
        .join(format!("{}.rs", config.target));
    path.is_file().then_some(path)
}

#[cfg(not(feature = "bindgen"))]
fn generate_bindings(config: &Config) {
    match prebuilt_bindings(config) {
        Some(prebuilt) => {
            println!("cargo:rerun-if-changed={}", prebuilt.display());
            fs::copy(&prebuilt, config.out_dir.join("bindings.rs"))
                .expect("Couldn't copy the prebuilt bindings!");
        }
        None => panic!(
            "btls-sys has no prebuilt bindings for target `{}` with these settings; \
             enable the `bindgen` feature to generate them",
            config.target
        ),
    }
}

#[cfg(feature = "bindgen")]
fn generate_bindings(config: &Config) {
    if let Some(prebuilt) = prebuilt_bindings(config) {
        println!("cargo:rerun-if-changed={}", prebuilt.display());
        fs::copy(&prebuilt, config.out_dir.join("bindings.rs"))
            .expect("Couldn't copy the prebuilt bindings!");
        return;
    }

    let include_path = config.env.include_path.clone().unwrap_or_else(|| {
        if let Some(bssl_path) = &config.env.path {
            return check_include_path(bssl_path.join("include"))
                .expect("config has invalid include path");
        }

        let src_path = get_boringssl_source_path(config);
        check_include_path(src_path.join("include"))
            .or_else(|_| check_include_path(src_path.join("src").join("include")))
            .expect("can't find usable include path")
    });

    let target_rust_version =
        bindgen::RustTarget::stable(77, 0).expect("bindgen does not recognize target rust version");

    let mut builder = bindgen::Builder::default()
        .rust_target(target_rust_version) // bindgen MSRV is 1.70, so this is enough
        .derive_copy(true)
        .derive_debug(true)
        .derive_default(true)
        .derive_eq(false)
        .derive_partialeq(false)
        .default_enum_style(bindgen::EnumVariation::NewType {
            is_bitfield: false,
            is_global: false,
        })
        .default_macro_constant_type(bindgen::MacroTypeVariation::Signed)
        .generate_comments(true)
        .fit_macro_constants(false)
        .size_t_is_usize(true)
        // Prebuilt bindings are the same for every profile.
        .layout_tests(config.env.debug.is_some() && config.env.write_bindings.is_none())
        .prepend_enum_name(true)
        .blocklist_type("max_align_t") // Not supported by bindgen on all targets, not used by BoringSSL
        // BoringSSL's own headers and what they use: the macros of the system headers differ
        // between SDK versions, which would make the prebuilt bindings depend on the build machine.
        .allowlist_file(r".*[/\\]openssl[/\\][^/\\]+\.h")
        .clang_args(get_extra_clang_args_for_bindgen(config))
        .clang_arg("-I")
        .clang_arg(include_path.display().to_string());

    if let Some(sysroot) = &config.env.sysroot {
        builder = builder
            .clang_arg("--sysroot")
            .clang_arg(sysroot.display().to_string());

        // we need to add special platform header file with env for support cross building
        let target_include_dir = sysroot.join(format!(
            "usr/include/{}-{}-{}",
            config.target_arch, config.target_os, config.target_env
        ));
        if target_include_dir.is_dir() {
            builder = builder
                .clang_arg("-I")
                .clang_arg(target_include_dir.display().to_string());
        }
    }

    if config.features.prefix_symbols {
        builder = builder.parse_callbacks(Box::new(PrefixCallback));
    }

    let must_have_headers = [
        "aes.h",
        "asn1_mac.h",
        "asn1t.h",
        "blake2.h",
        "blowfish.h",
        "cast.h",
        "chacha.h",
        "cmac.h",
        "cpu.h",
        "curve25519.h",
        "des.h",
        "dtls1.h",
        "err.h",
        "hkdf.h",
        "hpke.h",
        "ossl_typ.h",
        "pkcs12.h",
        "poly1305.h",
        "x509v3.h",
    ];
    let headers = [
        "hmac.h",
        "hrss.h",
        "md4.h",
        "md5.h",
        "mlkem.h",
        "obj_mac.h",
        "objects.h",
        "opensslv.h",
        "rand.h",
        "rc4.h",
        "ripemd.h",
        "siphash.h",
        "srtp.h",
        "trust_token.h",
    ];
    for (i, header) in must_have_headers.into_iter().chain(headers).enumerate() {
        let header_path = include_path.join("openssl").join(header);
        if header_path.exists() {
            builder = builder.header(header_path.to_str().unwrap());
        } else {
            let err = format!("'openssl/{header}' is missing from '{}'. The include path may be incorrect or contain an outdated version of OpenSSL/BoringSSL", include_path.display());
            let required = i < must_have_headers.len();
            println!(
                "cargo::{}={err}",
                if required { "error" } else { "warning" }
            );
        }
    }

    let bindings = builder.generate().expect("Unable to generate bindings");
    let mut source_code = Vec::new();
    bindings
        .write(Box::new(&mut source_code))
        .expect("Couldn't serialize bindings!");
    ensure_err_lib_enum_is_named(&mut source_code);
    if let Some(dir) = &config.env.write_bindings {
        fs::create_dir_all(dir).expect("Couldn't create the bindings directory!");
        fs::write(dir.join(format!("{}.rs", config.target)), &source_code)
            .expect("Couldn't write the prebuilt bindings!");
    }
    fs::write(config.out_dir.join("bindings.rs"), source_code).expect("Couldn't write bindings!");
}

/// err.h has anonymous `enum { ERR_LIB_NONE = 1 }`, which makes a dodgy `_bindgen_ty_1` name
#[cfg(feature = "bindgen")]
fn ensure_err_lib_enum_is_named(source_code: &mut Vec<u8>) {
    let src = String::from_utf8_lossy(source_code);
    let enum_type = src
        .split_once("ERR_LIB_SSL:")
        .and_then(|(_, def)| Some(def.split_once('=')?.0))
        .unwrap_or("_bindgen_ty_1");

    source_code.extend_from_slice(
        format!("\n/// Newtype for [`ERR_LIB_SSL`] constants\npub use {enum_type} as ErrLib;\n")
            .as_bytes(),
    );
}
