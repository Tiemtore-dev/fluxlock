// Only a browser product name is shared; versions and device information stay local.
export async function browserName(): Promise<string> {
  const agent = navigator as Navigator & { brave?: { isBrave(): Promise<boolean> }; userAgentData?: { brands: { brand: string }[] } }
  if (/Firefox\//u.test(agent.userAgent)) return 'Firefox'
  try { if (await agent.brave?.isBrave()) return 'Brave' } catch { /* Detection may be disabled. */ }
  const brands = agent.userAgentData?.brands.map((entry) => entry.brand) || []
  if (brands.includes('Microsoft Edge') || /Edg\//u.test(agent.userAgent)) return 'Microsoft Edge'
  if (brands.includes('Opera') || /OPR\//u.test(agent.userAgent)) return 'Opera'
  if (brands.includes('Vivaldi') || /Vivaldi\//u.test(agent.userAgent)) return 'Vivaldi'
  if (brands.includes('Arc')) return 'Arc'
  if (brands.includes('Google Chrome')) return 'Google Chrome'
  return 'Chromium'
}
