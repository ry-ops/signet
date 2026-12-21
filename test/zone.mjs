// A fake DNS zone for tests: { 'name|TYPE': ['data', ...] }, NX names listed separately.
export function zoneResolver(zone, nx = []) {
  const calls = [];
  const fn = async (name, type) => {
    calls.push(`${name}|${type}`);
    const key = `${name.toLowerCase()}|${type}`;
    if (key in zone) {
      const v = zone[key];
      if (v === 'ERROR') return { status: 'ERROR', answers: [], cnames: [], error: 'test failure' };
      return { status: 'NOERROR', answers: v.map((data) => ({ name, type, data })), cnames: [] };
    }
    if (nx.includes(name.toLowerCase())) return { status: 'NXDOMAIN', answers: [], cnames: [] };
    return { status: 'NOERROR', answers: [], cnames: [] };
  };
  fn.calls = calls;
  return fn;
}
