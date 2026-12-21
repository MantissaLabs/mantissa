# GPU setup for Mantissa

Request whole GPUs with `gpu: (count: 1)` and choose the execution platform.
Each worker reserves CPU, memory and GPUs together. Docker uses NVIDIA
devices managed by the host driver. Firecracker uses GPUs bound to `vfio-pci`.
The scheduler tracks both in one inventory.

## Selecting GPUs

Omit `gpu` for CPU-only workloads. To request GPUs, specify a positive count.
Each device must meet every requirement and all devices must be on one worker.
For example, this task needs two H100s with at least 70 GiB each.

```bash
mantissa tasks start inference --image ghcr.io/org/inference:latest \
  --cpu 2 --memory 4GiB --gpu-count 2 --gpu-model H100 \
  --gpu-min-memory 70GiB --gpu-min-compute-capability 9.0
```

The same flags work with `jobs run`, `agents submit` and
[`sbx create`](sandboxes.md#reserving-gpus). In manifests, put
`gpu` in the service task's `resources` or the job or agent's
`execution.resources`. Direct REST task requests put `gpu` beside `cpu_millis`.
Sandboxed agents and standalone sandboxes can request GPUs on
[Firecracker](#sandboxed-gpu-access) or [Docker](#sandboxed-docker-workloads).

```ron
resources: (
    cpu_millis: 2000,
    memory_mb: 4096,
    gpu: (
        count: 2,
        model: "H100",
        min_memory: "70GiB",
        min_compute_capability: "9.0",
    ),
),
```

Only `count` is required. Use `mantissa scheduler slots --details` to see
what workers report.

- `model` matches a whole word or phrase in the device name, ignoring case.
  `H100` matches `NVIDIA H100 80GB HBM3` and `A10` never matches `A100`.
- `min_memory` checks total device memory. It does not impose a memory limit.
  Use the reported capacity, which can differ from the advertised size.
- `min_compute_capability` compares the CUDA compute capability as a major
  and minor version. A device reporting `10.0` satisfies `9.0`.

Devices with a missing property can only satisfy requests that omit that
property. Among matching devices, a worker prefers the smallest known memory
size so larger cards remain available.

For a batch, Mantissa prioritizes requests with fewer spare matching cards.
While planning, it can change which free cards it selects on the same worker
to fit another request. Prepared leases and running workloads keep their GPUs.

Replace the old `gpu_count: 1` manifest field with `gpu: (count: 1)`.
Upgrade clients and workers together because workload and scheduler messages
have changed.

## CUDA libraries in sandboxed images

Docker and Firecracker supply the NVIDIA driver. Package the CUDA runtime
and framework libraries with your application. For GPU workloads, the
sandbox helper grants read access to `lib` and `lib64` under `/usr/local/cuda`
and `/opt/cuda`, including versioned installations such as `/usr/local/cuda-12.8`.
It also recognizes the toolkit's `targets/<architecture>-linux/lib` directories
for `x86_64`, `sbsa` and `aarch64`.

The loader can follow symlinks to allowed directories. Setting
`LD_LIBRARY_PATH` alone does not grant access to other paths.

## Firecracker GPU passthrough

Firecracker v1.19.0 provides [PCI passthrough as a developer preview](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/device-passthrough.md).
Mantissa attaches the reserved PCI functions before boot. There is no hotplug
or GPU state restore. Limit access to trusted workloads because device firmware
changes can survive a reset.

1. Prepare a [Firecracker worker](configuration.md#firecracker) with KVM, an
   IOMMU and interrupt remapping enabled. Disable unsafe VFIO modes. The worker
   must be able to lock the entire guest memory allocation for DMA.
2. Dedicate each GPU to `vfio-pci` before starting Mantissa. Use an NVIDIA
   display controller supported by the [open kernel modules](https://github.com/NVIDIA/open-gpu-kernel-modules)
   and the packaged driver. The card must support MSI-X and PCI reset and
   be the only function in its IOMMU group. Check
   that `/dev/vfio/vfio` and `/dev/vfio/<group>` exist. Mantissa does not
   change host driver bindings.
3. [Install a guest release](registry.md#select-a-firecracker-guest) and check
   that `mantissa guest status` shows an NVIDIA digest. The standard guest
   stays module-free. A GPU request selects the signed NVIDIA guest
   and reserves another 1 GiB per VM for the driver and initramfs unpacking.
   This leaves the application's memory limit unchanged.
4. Choose how Mantissa discovers GPUs on this worker. Drain GPU workloads
   before changing driver bindings. Restart the worker after changing the
   configuration or drivers.

| Setting under `runtimes.microvm` | Firecracker GPU scheduling |
| --- | --- |
| Omitted (default) | Discover eligible GPUs bound to `vfio-pci` at startup. |
| `gpu_pci_addresses: ["0000:01:00.0"]` | Use only the listed devices. An unavailable device has no automatic substitute outside the list. |
| `gpu_pci_addresses: []` | Disable GPU scheduling for Firecracker. CPU-only VMs can still run. |

**Before upgrading a shared host**, restrict the list or set it to `[]` if
another VM manager also uses VFIO. Discovery checks for busy groups at startup,
but the worker cannot reserve devices on behalf of other software. An idle GPU
dedicated to another manager could become available to Mantissa.

The host NVIDIA driver cannot query a GPU bound to `vfio-pci`. Count-only
requests work with discovery alone. To enable model, memory or compute
requirements, record the corresponding properties before binding the GPU to
VFIO. The worker trusts these values. Update them when replacing a card.

For example, this worker allows one GPU and describes its capabilities.
Use lowercase PCI addresses with the domain, bus, device and function.
The optional `gpu_capabilities` map only describes eligible devices. It
does not enable devices or restrict automatic discovery.

```ron
(
    runtimes: (
        microvm: (
            gpu_pci_addresses: ["0000:01:00.0"],
            gpu_capabilities: {
                "0000:01:00.0": (
                    model: "NVIDIA H100",
                    memory: "79GiB",
                    compute_capability: "9.0",
                ),
            },
        ),
    ),
)
```

The worker compares PCI addresses to avoid counting the same card twice.
On mixed workers it excludes Docker devices without a known PCI address.
A recovered lease or reservation blocks reuse under another driver until release.

The scheduler identifies each available Firecracker device as
`vfio:<PCI address>`. Check the startup logs for excluded devices and use
`mantissa scheduler slots --details` to inspect reservations. Firecracker
workers can schedule these devices without NVML or the NVIDIA Container Toolkit.

```bash
mantissa tasks start inference \
  --image ghcr.io/org/inference:latest \
  --execution-platform microvm \
  --cpu 1 --memory 4GiB --gpu-count 1
```

For a service, set `execution_platform: "microvm"` on the task and
`gpu: (count: 1)` under `resources`. The guest checks the number of GPUs and
their drivers before starting the application. The NVIDIA guest loads
`nvidia` and `nvidia-uvm`, disables further module loading and exposes only
the assigned NVIDIA cards, `nvidiactl` and `nvidia-uvm` for compute.
If a driver or required device node is missing, the guest stops the launch.

The guest provides NVIDIA 580.196.11 firmware, the CUDA driver, PTX compiler,
NVML and `nvidia-smi`. Its read-only directory `/mantissa-nvidia` comes first
in `PATH` and `LD_LIBRARY_PATH` for start and exec. Use a glibc-based Linux
image with a compatible CUDA runtime and the libraries your application
needs. Keep the kernel driver out of the application image. See the
[NVIDIA license](https://www.nvidia.com/en-eu/drivers/nvidia-license/linux/).

Before deploying to a new GPU model, run `nvidia-smi -L` inside the VM,
check that the number of devices matches the reservation and run a CUDA
computation. For example, this command in a PyTorch image should print `8.0`.

```bash
python - <<'PYTHON'
import torch

print(torch.ones(8, device="cuda").sum().item())
PYTHON
```

After the task stops, repeat the test to check device reset and reuse.

### Sandboxed GPU access

A sandboxed Firecracker workload needs a signed NVIDIA guest whose
`programs.sandbox_gpu` flag is true. An NVIDIA digest alone confirms that
the release includes a driver. Mantissa checks the flag at submission and
again before launching a saved workload. If the saved guest lacks support,
select a compatible release and resubmit the workload.

The guest grants the main process and each exec command read and write
access to the assigned cards, `/dev/nvidiactl` and `/dev/nvidia-uvm`.
It grants read access to `/mantissa-nvidia`, `/proc/devices`,
`/proc/driver/nvidia/params` and `/proc/driver/nvidia/gpus`. The workspace
and network rules stay in effect. Device numbers come from the guest
driver and can differ from host device numbers.

Run the device count and CUDA checks above under the workload's sandbox
policy before relying on GPU access. A successful VM boot alone does
not verify that a sandboxed application can run CUDA.

## Docker with NVIDIA GPUs

### Prerequisites

- Linux host with NVIDIA GPU(s).
- Docker installed and running (Mantissa uses Docker via Bollard).
- NVIDIA kernel driver installed and working.
- NVIDIA Container Toolkit installed and configured for Docker.

### 1) Install NVIDIA driver

Install the NVIDIA driver using your distro packaging or the NVIDIA installer. Verify the driver
is working before moving on:

```bash
nvidia-smi
```

If `nvidia-smi` fails, the driver is not installed or not loaded.

### 2) Install NVIDIA Container Toolkit

Install the NVIDIA Container Toolkit using the official instructions for your distro. Example for
Debian/Ubuntu (adapt if your environment differs):

```bash
# Install the NVIDIA Container Toolkit
sudo apt-get update
sudo apt-get install -y nvidia-container-toolkit

# Configure Docker to use the NVIDIA runtime
sudo nvidia-ctk runtime configure --runtime=docker

# Restart Docker
sudo systemctl restart docker
```

### 3) Validate GPU access from Docker

Make sure Docker can see the GPU devices:

```bash
docker run --rm --gpus all nvidia/cuda:12.4.0-base-ubuntu22.04 nvidia-smi
```

You should see the GPU inventory. If this fails, the runtime is not configured correctly.

### 4) How Mantissa maps GPUs

For Docker workloads, Mantissa reserves only cards for which NVML reports
a full GPU UUID. The worker sends the same UUIDs to Docker's
`DeviceRequests` API and to `NVIDIA_VISIBLE_DEVICES`. It requests
the `compute` and `utility` driver capabilities. Without a GPU reservation
the worker sets `NVIDIA_VISIBLE_DEVICES=void`, even for CUDA images that
request all GPUs by default.

These settings override the image and workload environment. Mantissa also
removes requests for MIG management devices and IMEX channels. Applications
can still use `CUDA_VISIBLE_DEVICES` to select among assigned GPUs.

### Sandboxed Docker workloads

Install the matching `mantissa-sandbox-init` on each Docker worker. The
worker looks up the reserved cards by full UUID through local NVML. A
missing UUID or an unavailable driver prevents the launch. The worker uses
the driver's device numbers for the sandbox, even when an operator uses
numeric IDs for scheduling.

The sandbox grants read and write access to the assigned `/dev/nvidiaN`
files, `/dev/nvidiactl` and `/dev/nvidia-uvm`. It grants read access to
`/proc/devices` and `/proc/driver/nvidia/params`. Docker supplies the driver
libraries through the NVIDIA Container Toolkit.

Before creating the workload, Mantissa runs the helper in a disposable
container with the same devices, image and policy. The helper checks that
the image user can open the expected character devices. Later `exec`
commands reuse the stored policy and check the device identities again.
Verify `nvidia-smi -L` and a CUDA computation under the workload's policy
on each worker before relying on GPU access.

### 5) Optional per-device overrides

Use `gpu.device_overrides` to exclude a card or give it a scheduler ID.
Docker always receives the physical UUID, even when the scheduler ID is
numeric. Separate multiple entries with a semicolon.

```ron
gpu: (
    device_overrides: Some("pci:0000:81:00.0=id:inference"),
)
```

Choose a selector for each card.

- `uuid:<value>` (preferred, stable)
- `pci:<bus>` / `pcibus:<bus>` / `pcibusid:<bus>`
- `index:<n>`

PCI selectors match both the Linux address `0000:81:00.0` and the
zero-padded NVML address `00000000:81:00.0`. The first matching rule wins.

Use `disable` to exclude the device or `id:<device_id>` to set its scheduler
ID. Prefer a UUID selector because driver indexes can change across reboots.

### 6) Request GPUs in Mantissa

#### CLI

```bash
mantissa tasks start my-task \
  --image ghcr.io/org/app:latest \
  --cpu 1 \
  --memory 1GiB \
  --gpu-count 1
```

#### Service manifest

```ron
(
    name: "gpu-service",
    tasks: [
        (
            name: "inference",
            image: "ghcr.io/org/inference:latest",
            replicas: 1,
            resources: (
                cpu_millis: 1000,
                memory_mb: 4096,
                gpu: (count: 1),
            ),
        ),
    ],
)
```

### 7) Common failure modes

- `nvidia-smi` fails: driver missing or not loaded.
- `docker run --gpus all ...` fails: NVIDIA Container Toolkit not installed or runtime not
  configured.
- Mantissa schedules GPU tasks but containers cannot see GPUs: Docker runtime not configured
  or the node was not restarted after installation.
