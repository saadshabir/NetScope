# Local checks for NetScope

During iteration, reuse Cargo's existing target directory and run one Cargo
command at a time. Keep separate targets for isolated comparisons. When heat
or CPU use is a concern, use `-j 1` for compilation and `-- --test-threads=1`
for the Rust test harness. These flags do not limit threads inside NetScope.

Choose a focused check for the code you changed. For example, use
`cargo test --locked --test pcap_investigations` for the investigation fixtures.
The `dashboard_shutdown` test needs default features. The `headless` test
needs `cargo test --locked --no-default-features --test headless`. Check the
test count because the wrong feature selection can run zero tests.

For capture timestamp or replay changes, run
`cargo test --locked --lib cumulative_ack` for TCP RTT with backward timestamps.
In `pcap_investigations`, use `malformed_frames_advance_dns_time_between_checkpoints`
for DNS reader order and `capacity_reclaims_idle_flows_before_evicting_active_ones`
for idle expiry under capacity pressure.

For full verification, follow `.github/workflows/ci.yml` in both feature
configurations. Report which checks actually ran.
