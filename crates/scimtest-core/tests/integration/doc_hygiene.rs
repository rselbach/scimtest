use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate dir has parent")
        .parent()
        .expect("crates dir has workspace parent")
        .to_path_buf()
}

fn collect_markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        panic!("failed to read directory {}", dir.display());
    };
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, ".git" | "target" | "vendor") {
                continue;
            }
            collect_markdown_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
            out.push(path);
        }
    }
}

fn extract_inline_markdown_links(content: &str) -> Vec<&str> {
    let mut links = Vec::new();
    let mut rest = content;
    while let Some(idx) = rest.find("](") {
        let after = &rest[idx + 2..];
        let Some(end) = after.find(')') else {
            break;
        };
        let raw_target = after[..end].trim();
        let target = raw_target.split_whitespace().next().unwrap_or("");
        if !target.is_empty() {
            links.push(target);
        }
        rest = &after[end + 1..];
    }
    links
}

#[test]
fn repo_markdown_links_and_terms_are_clean() {
    let root = repo_root();
    let readme_path = root.join("README.md");
    assert!(readme_path.exists(), "root README.md must exist");
    let readme_bytes = fs::read(&readme_path).expect("read README.md");
    assert!(
        readme_bytes.len() <= 4096,
        "README.md grew to {} bytes (limit 4096)",
        readme_bytes.len()
    );

    let mut md_files = Vec::new();
    collect_markdown_files(&root, &mut md_files);
    md_files.sort();
    assert!(!md_files.is_empty(), "expected at least README.md");

    for path in md_files {
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        let lower = text.to_ascii_lowercase();
        for banned in ["goreleaser", "verify-scimtest", "web ui"] {
            assert!(
                !lower.contains(banned),
                "{} contains banned stale term {:?}",
                path.display(),
                banned
            );
        }

        let base_dir = path.parent().expect("markdown file has parent directory");
        for target in extract_inline_markdown_links(&text) {
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
                || target.starts_with('#')
            {
                continue;
            }
            let rel = target
                .split(['#', '?'])
                .next()
                .unwrap_or("")
                .trim_matches(['<', '>']);
            if rel.is_empty() {
                continue;
            }
            let resolved = base_dir.join(rel);
            assert!(
                resolved.exists(),
                "{} links to missing local path {:?} (resolved {})",
                path.display(),
                target,
                resolved.display()
            );
        }
    }
}

#[test]
fn site_github_links_resolve_to_repo_paths() {
    let root = repo_root();
    let site_path = root.join("site/index.html");
    let html = fs::read_to_string(&site_path).expect("read site/index.html");

    for banned in [
        "agent skill",
        "docs/api.md",
        "docs/automation.md",
        "tree/main/docs",
    ] {
        assert!(
            !html.contains(banned),
            "site/index.html still contains stale reference {banned:?}"
        );
    }

    for prefix in [
        "https://github.com/rselbach/scimtest/blob/main/",
        "https://github.com/rselbach/scimtest/tree/main/",
    ] {
        let mut rest = html.as_str();
        while let Some(idx) = rest.find(prefix) {
            let after = &rest[idx + prefix.len()..];
            let end = after
                .find(['"', '\'', '#', '?', '<'])
                .unwrap_or(after.len());
            let rel_path = &after[..end];
            assert!(
                !rel_path.is_empty(),
                "empty repo link after {prefix} in site/index.html"
            );
            let target = root.join(rel_path);
            assert!(
                target.exists(),
                "site/index.html references missing repo path {prefix}{rel_path}"
            );
            rest = &after[end..];
        }
    }
}

#[test]
fn packaging_script_readme_target_exists() {
    let root = repo_root();
    let script_path = root.join("packaging/rust/package-server.sh");
    let script = fs::read_to_string(&script_path).expect("read package-server.sh");
    assert!(
        script.contains("README.md"),
        "packaging/rust/package-server.sh must reference README.md"
    );
    assert!(
        root.join("README.md").exists(),
        "README.md required by packaging/rust/package-server.sh is missing"
    );
}
