use std::fs;
use std::path::{Path, PathBuf};
use log::warn;

pub struct CgroupManager {
    base_path: PathBuf,
}

impl CgroupManager {
    pub fn new() -> Self {
        let base_path = PathBuf::from("/sys/fs/cgroup/guardian");

        // Try to enable CPU controller in the root and base path
        let _ = Self::enable_cpu_controller(Path::new("/sys/fs/cgroup"));

        if !base_path.exists() {
            if let Err(e) = fs::create_dir_all(&base_path) {
                warn!("Failed to create cgroup directory: {}", e);
            }
        }

        let _ = Self::enable_cpu_controller(&base_path);

        Self { base_path }
    }

    fn enable_cpu_controller(path: &Path) -> std::io::Result<()> {
        let control_file = path.join("cgroup.subtree_control");
        if control_file.exists() {
            fs::write(control_file, "+cpu")?;
        }
        Ok(())
    }

    pub fn apply_limit(&self, pid: u32, cpu_percentage: u32) -> std::io::Result<()> {
        let bot_cgroup = self.base_path.join(format!("bot_{}", pid));
        if !bot_cgroup.exists() {
            fs::create_dir(&bot_cgroup)?;
        }

        // Set CPU limit: cpu.max contains "max period"
        // 100000 is usually the default period (100ms)
        let period = 100000;
        let max = (period * cpu_percentage) / 100;

        fs::write(bot_cgroup.join("cpu.max"), format!("{} {}", max, period))?;

        // Move process to cgroup
        fs::write(bot_cgroup.join("cgroup.procs"), pid.to_string())?;

        Ok(())
    }
}
