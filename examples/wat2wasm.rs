fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let wat = std::fs::read_to_string(&a[1])?;
    std::fs::write(&a[2], wat::parse_str(&wat)?)?;
    Ok(())
}
