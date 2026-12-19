//! Files shared by the NVIDIA guest builder, boot verifier and PID 1.

pub const VERSION: &str = "580.196.11";
pub const MODULES: [&str; 2] = ["nvidia.ko", "nvidia-uvm.ko"];

/// Names the driver libraries CUDA loads at runtime, including its PTX compiler.
pub fn libraries(version: &str) -> [String; 6] {
    [
        "libcuda.so.1".into(),
        "libnvidia-ml.so.1".into(),
        "libnvidia-ptxjitcompiler.so.1".into(),
        "libnvidia-nvvm.so.4".into(),
        "libnvidia-nvvm70.so.4".into(),
        format!("libnvidia-gpucomp.so.{version}"),
    ]
}

/// Lists every allowed driver file under its path in the guest root filesystem.
pub fn files(version: &str) -> Vec<String> {
    let mut files = vec![
        format!("lib/firmware/nvidia/{version}/gsp_tu10x.bin"),
        format!("lib/firmware/nvidia/{version}/gsp_ga10x.bin"),
        "nvidia/copyright".into(),
        "nvidia/lib/nvidia-smi".into(),
    ];
    files.extend(MODULES.map(|name| format!("nvidia/{name}")));
    files.extend(libraries(version).map(|name| format!("nvidia/lib/{name}")));

    files
}
