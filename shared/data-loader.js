const SOURCES = {
  upstreamManifest: 'data/upstream-manifest.json',
  evidence: 'data/evidence.json',
  reviews: 'data/reviews.json',
};

/** Load the portal's published data and retain per-file failures for the UI. */
export async function loadPortalData() {
  const data = {};
  const errors = {};
  await Promise.all(Object.entries(SOURCES).map(async ([key, path]) => {
    try {
      const response = await fetch(path, { headers: { Accept: 'application/json' } });
      if (!response.ok) throw new Error(`Request failed (${response.status})`);
      data[key] = await response.json();
    } catch (error) {
      errors[key] = error instanceof Error ? error.message : String(error);
      data[key] = null;
    }
  }));
  return { ...data, errors };
}
