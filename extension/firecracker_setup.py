import json
import os
import argparse

def generate_config(kernel_path, rootfs_path, cpu_count, mem_size):
    config = {
        "boot-source": {
            "kernel_image_path": kernel_path,
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off",
        },
        "drive-system": {
            "drive_id": "rootfs",
            "path_on_host": rootfs_path,
            "is_root_device": True,
            "is_read_only": False,
        },
        "machine-config": {
            "vcpu_count": cpu_count,
            "mem_size_mib": mem_size,
        },
    }
    return config

def main():
    parser = argparse.ArgumentParser(description="Generate Firecracker VM configuration")
    parser.add_argument("--kernel", default="vmlinux", help="Path to the uncompressed kernel image")
    parser.add_argument("--rootfs", default="rootfs.ext4", help="Path to the root filesystem image")
    parser.add_argument("--cpus", type=int, default=1, help="Number of vCPUs")
    parser.add_argument("--mem", type=int, default=512, help="Memory size in MiB")
    parser.add_argument("--output", default="vm_config.json", help="Output JSON file name")

    args = parser.parse_args()

    config = generate_config(args.kernel, args.rootfs, args.cpus, args.mem)

    with open(args.output, "w") as f:
        json.dump(config, f, indent=4)

    print(f"Firecracker configuration generated: {args.output}")
    print("\nTo run Firecracker with this config:")
    print(f"firecracker --api-sock /tmp/firecracker.socket --config-file {args.output}")

if __name__ == "__main__":
    main()
