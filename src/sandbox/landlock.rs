use crate::policy::schema::Sandbox;
use ::landlock::{
    Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreatedAttr, ABI,
};
use std::os::fd::OwnedFd;
pub fn prepare(config: &Sandbox) -> anyhow::Result<OwnedFd> {
    let abi = ABI::V4;
    let all = AccessFs::from_all(abi);
    let net = AccessNet::from_all(abi);
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(all)?
        .handle_access(net)?
        .create()?;
    if config.read_only.is_empty() && config.read_write.is_empty() {
        // A policy without explicit paths can run system executables without
        // granting read access to home directories or the audit keys.
        for path in ["/usr", "/lib", "/lib64", "/bin", "/sbin"] {
            if std::path::Path::new(path).try_exists()? {
                rules = rules.add_rule(PathBeneath::new(
                    PathFd::new(path)?,
                    AccessFs::from_read(abi),
                ))?;
            }
        }
    } else {
        for (paths, access) in [
            (&config.read_only, AccessFs::from_read(abi)),
            (&config.read_write, all),
        ] {
            for path in paths {
                let fd = PathFd::new(path)?;
                let file = std::fs::File::from(std::os::fd::AsFd::as_fd(&fd).try_clone_to_owned()?);
                let rights = if file.metadata()?.is_dir() {
                    access
                } else {
                    access & AccessFs::from_file(abi)
                };
                rules = rules.add_rule(PathBeneath::new(fd, rights))?;
            }
        }
    }
    for &port in &config.tcp_ports {
        rules = rules.add_rule(NetPort::new(port, net))?;
    }
    Option::<OwnedFd>::from(rules).ok_or_else(|| anyhow::anyhow!("Landlock unavailable"))
}
