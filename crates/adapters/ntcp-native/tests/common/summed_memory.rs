/// The sum of the limits that `members` with this configuration have alone. A group had it as its limit when that
/// could be left out.
pub(crate) fn summed_memory(members: usize, config: &ntcp::EndpointConfig) -> ntcp::BufferMemory {
    let own = config.buffer_memory();
    ntcp::BufferMemory { low: members * own.low, pressure: members * own.pressure, high: members * own.high }
}
