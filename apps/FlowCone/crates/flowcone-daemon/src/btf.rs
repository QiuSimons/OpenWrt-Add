use aya::{Btf, Endianness};
use std::fs;
use std::path::Path;

const DETACHED_BTF_CANDIDATES: &[&str] = &[
    "/sys/kernel/btf/vmlinux",
    "/usr/lib/debug/boot/vmlinux",
    "/boot/vmlinux",
    "/lib/modules/vmlinux",
];

/// Parse the optional --btf file; reject invalid input.
pub(crate) fn load_custom_btf(custom_path: Option<&str>) -> Result<Option<Btf>, String> {
    let Some(p) = custom_path else {
        return Ok(None);
    };
    let b = Btf::parse_file(p, Endianness::default())
        .map_err(|e| format!("failed to parse BTF from '{}': {}", p, e))?;
    println!("flowcone: loaded custom BTF from {}", p);
    Ok(Some(b))
}

/// Find kernel BTF. The loader calls this for CO-RE relocations or typed ksyms.
pub(crate) fn load_kernel_btf_with(
    parse: &(dyn Fn(&[u8]) -> Result<Btf, aya::BtfError> + '_),
) -> Result<Btf, aya::EbpfError> {
    for path in DETACHED_BTF_CANDIDATES {
        if Path::new(path).exists()
            && let Ok(bytes) = fs::read(path)
            && let Ok(btf) = parse(&bytes)
        {
            return Ok(btf);
        }
    }
    Btf::from_sys_fs().map_err(aya::EbpfError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_btf_rejects_missing_and_malformed_inputs() {
        assert!(load_custom_btf(None).unwrap().is_none());
        let path = std::env::temp_dir().join(format!("flowcone-btf-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        assert!(load_custom_btf(path.to_str()).is_err());
        fs::write(&path, b"not a BTF file").unwrap();
        assert!(load_custom_btf(path.to_str()).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    #[ignore = "requires readable native kernel BTF"]
    fn native_btf_loads_through_custom_and_discovery_paths() {
        let path = DETACHED_BTF_CANDIDATES
            .iter()
            .find(|path| Path::new(path).is_file())
            .expect("requires readable native kernel BTF");
        assert!(load_custom_btf(Some(path)).unwrap().is_some());
        load_kernel_btf_with(&|bytes| Btf::parse(bytes, Endianness::default())).unwrap();
    }
}
