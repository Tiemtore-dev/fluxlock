import { translate } from "./language"
/** Local WebView camera adapter. A late permission reply cannot revive a cancelled scan. */
export function releaseCamera(stream: MediaStream | undefined) {
  stream?.getTracks().forEach((track) => track.stop())
}
export async function acquireCamera(deviceId?: string): Promise<MediaStream> {
  if (!navigator.mediaDevices?.getUserMedia) throw new Error(translate("Caméra indisponible. Utilisez le code manuel."))
  return navigator.mediaDevices.getUserMedia({ audio: false, video: { ...(deviceId ? { deviceId: { exact: deviceId } } : {}), facingMode: { ideal: 'environment' }, width: { ideal: 640 }, height: { ideal: 480 } } })
}
export function cameraError(error: unknown) {
  const name = error instanceof DOMException ? error.name : ''
  if (name === 'NotAllowedError' || name === 'SecurityError') return translate("Autorisation caméra refusée. Vous pouvez utiliser le code manuel.")
  if (name === 'NotFoundError' || name === 'OverconstrainedError') return translate("Aucune caméra compatible. Utilisez le code manuel.")
  if (name === 'NotReadableError' || name === 'AbortError') return translate("Caméra occupée ou interrompue. Fermez les autres applications puis réessayez.")
  return error instanceof Error ? error.message : String(error)
}

export async function listCameras() {
  if (!navigator.mediaDevices?.enumerateDevices) return []
  return (await navigator.mediaDevices.enumerateDevices()).filter(device => device.kind === 'videoinput').map((device, index) => ({ id: device.deviceId, label: device.label || translate("Caméra {0}", index + 1) }))
}
