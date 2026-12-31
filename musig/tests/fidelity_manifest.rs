//! The manifest of the crate against the manifest of the Ristretto original:
//! the same dependencies with the same version requirements but for a newer
//! rand, decaf448 in the place of curve25519-dalek, and no `nightly` feature.

/// The entries of one table of the crate's manifest: its lines without the
/// comments and the blank ones.
fn manifest_table(header: &str) -> Vec<&'static str> {
    include_str!("../Cargo.toml")
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

#[test]
fn manifest_keeps_the_dependencies_of_the_original() {
    // The `[dependencies]` of the original with their version requirements
    // as written there, but for the newer rand.
    let expected = [
        ("thiserror", "\"1\""),
        ("merlin", "\"3\""),
        ("rand", "\"0.10\""),
        ("subtle", "\"2\""),
        ("decaf448", "path = \"../decaf448\""),
        ("serde", "version = \"1.0\""),
    ];

    let dependencies = manifest_table("[dependencies]");
    assert_eq!(dependencies.len(), expected.len(), "{:?}", dependencies);
    for (name, requirement) in expected {
        let entry = dependencies
            .iter()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
            .unwrap_or_else(|| panic!("no dependency on {}", name));
        assert!(entry.contains(requirement), "{} = {}", name, entry);
    }

    // The features of the original: points and scalars are serialized and
    // drawn at random, and the types of the crate derive the serde traits.
    for (name, feature) in [
        ("decaf448", "\"serde\""),
        ("decaf448", "\"rand_core\""),
        ("serde", "\"derive\""),
    ] {
        let entry = dependencies
            .iter()
            .find(|line| line.starts_with(name))
            .unwrap();
        assert!(entry.contains(feature), "{}", entry);
    }

    // Starsig is the sibling crate of this workspace, as in the original.
    assert_eq!(
        manifest_table("[dependencies.starsig]"),
        ["path = \"../starsig\""]
    );
}

#[test]
fn manifest_has_the_features_of_the_original_without_nightly() {
    assert_eq!(manifest_table("[features]"), ["default = []"]);
}
