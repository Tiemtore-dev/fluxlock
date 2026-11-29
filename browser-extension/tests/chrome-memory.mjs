// Deterministic state-machine fixture. Real permission/storage/content-script
// behavior is checked separately in watch-browser.mjs with the MV3 package.
export function memoryApis() {
  const areas = {}
  const area = (name) => {
    const data = {}; areas[name] = data
    return { async get(key) { return structuredClone(key == null ? data : Object.fromEntries((Array.isArray(key) ? key : [key]).filter((k) => k in data).map((k) => [k, data[k]]))) }, async set(items) { Object.assign(data, structuredClone(items)) }, async remove(keys) { for (const key of Array.isArray(keys) ? keys : [keys]) delete data[key] }, async setAccessLevel({ accessLevel }) { this.accessLevel = accessLevel } }
  }
  const granted = new Set(), alarms = new Map(), scripts = new Map(), listeners = []
  return { areas, granted, alarms, scripts, listeners, storage: { local: area('local'), session: area('session') },
    permissions: { async contains({ origins }) { return origins.every((o) => granted.has(o)) }, async request({ origins }) { for (const o of origins) granted.add(o); return true }, async remove({ origins }) { for (const o of origins) granted.delete(o); for (const fn of listeners) fn(); return true }, onRemoved: { addListener(fn) { listeners.push(fn) } } },
    alarmApi: { async create(name, info) { alarms.set(name, structuredClone(info)) }, async clear(name) { return alarms.delete(name) }, onAlarm: { addListener() {} } },
    action: { async setBadgeText() {}, async setBadgeBackgroundColor() {} },
    scriptApi: { async getRegisteredContentScripts() { return [...scripts.values()] }, async registerContentScripts(values) { for (const v of values) scripts.set(v.id, structuredClone(v)) }, async unregisterContentScripts({ ids }) { for (const id of ids) scripts.delete(id) } },
  }
}
