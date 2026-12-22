// Site settings. Change these in one place when the name or repo is set.
export const CONFIG = {
  name: 'Signet',
  // owner/repo on GitHub, used for the star count and the star button.
  repo: 'ry-ops/signet',
  // The helper Worker (worker/). It fetches MTA-STS policy files and BIMI
  // logos, which browsers can't read from other sites, and is the last DNS
  // fallback. Leave empty to run with no helper; a fork can point this at its
  // own copy (see worker/README.md).
  workerUrl: 'https://signet-api.ry-ops.dev',
};
