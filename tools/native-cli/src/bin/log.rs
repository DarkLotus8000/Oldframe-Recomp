fn main() {
    oldframe_tools::logging::pass(std::env::args().skip(1).collect::<Vec<_>>().join(" "));
}
