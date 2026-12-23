import { translate } from "../lib/language"
import { useEffect, useId, useRef, useState } from 'react'
import { Button } from '../design-system/atoms'
import { visual, type VisualOperation, type VisualTicket, type VisualGroup } from '../lib/vault-service'
import { acquireCamera, listCameras, cameraError, releaseCamera } from '../lib/qr-camera'
import { TemporaryCode } from './TemporaryCode'

export function VisualCode({ id, code, active = true, group = false }: { id: string; code: string; active?: boolean; group?: boolean }) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const [manual, setManual] = useState(false)
  const [error, setError] = useState('')
  const [expired, setExpired] = useState(false)
  const [expiresAt, setExpiresAt] = useState(() => performance.now() + 300000)
  useEffect(() => {
    if (!active) return
    const timer = setTimeout(() => setExpired(true), Math.max(0, expiresAt - performance.now()))
    return () => clearTimeout(timer)
  }, [active, expiresAt])
  useEffect(() => {
    let live = true
    const el = canvas.current
    const clear = () => { if (el) { el.width = 0; el.height = 0 } }
    if (active && !expired && !manual && document.visibilityState !== 'hidden') {
      void (group ? visual.groupCode() : visual.offer(id)).then((qr) => {
        if (!live || !el) { qr.dark.fill(0); return }
        const context = el.getContext('2d')
        const scale = 4
        el.width = el.height = (qr.width + 8) * scale
        if (context) {
          context.fillStyle = '#fff'; context.fillRect(0, 0, el.width, el.height)
          context.fillStyle = '#000'
          qr.dark.forEach((value, i) => { if (value) context.fillRect((i % qr.width + 4) * scale, (Math.floor(i / qr.width) + 4) * scale, scale, scale) })
        }
        qr.dark.fill(0)
        setExpiresAt(current => Math.min(current, performance.now() + qr.expires_in * 1000))
      }).catch((reason) => { if (live) setError(String(reason)) })
    }
    const hide = () => { if (document.hidden) { clear(); setExpired(true) } }
    document.addEventListener('visibilitychange', hide)
    return () => { live = false; clear(); document.removeEventListener('visibilitychange', hide) }
  }, [id, active, manual, group, expired])
  return <div className="workspace-stack">
    {!manual && !expired && active && <canvas ref={canvas} aria-label={group ? translate("Identifiant public du groupe en QR") : translate("QR temporaire FluxLock à scanner sur l’autre appareil")} role="img" style={{ width: 'min(100%, 340px)', height: 'auto', imageRendering: 'pixelated' }} />}
    {expired && <p role="status">{group ? translate("Affichage du QR masqué. Affichez à nouveau l’identifiant public pour recommencer.") : translate("QR masqué ou expiré. Recréez une offre pour recommencer.")}</p>}
    {error && <p role="alert">{error}</p>}
    {manual && active && !expired && <TemporaryCode code={code} publicValue={group} />}
    <div><Button variant="secondary" onClick={() => setManual(!manual)}>{manual ? translate("Afficher le QR code") : group ? translate("Afficher l’identifiant public") : translate("Utiliser le code manuel")}</Button></div>
    <p className="workspace-label">{group ? translate("Ce QR contient un identifiant public. Il n’accorde aucun droit et ne remplace aucune confirmation.") : translate("Ce QR est temporaire. Ne le photographiez ni ne le partagez. Vérifiez ensuite le code sur les deux appareils.")}</p>
  </div>
}

export function VisualScanner({ operation, active, onRead, onGroup, onCancel }: { operation: VisualOperation; active: boolean; onRead: (ticket: VisualTicket) => void; onGroup?: (group: VisualGroup) => void; onCancel: () => void }) {
  const cameraSelectorId = useId()
  const region = useRef<HTMLElement>(null)
  const video = useRef<HTMLVideoElement>(null)
  const releasePending = useRef<Promise<void>>(Promise.resolve())
  const [error, setError] = useState('')
  const [retry, setRetry] = useState(0)
  const [cameraId, setCameraId] = useState('')
  const [cameras, setCameras] = useState<{ id: string; label: string }[]>([])
  const [status, setStatus] = useState(translate("Autorisation de la caméra…"))
  const callback = useRef(onRead); callback.current = onRead
  const groupCallback = useRef(onGroup); groupCallback.current = onGroup
  useEffect(() => {
    if (!active) return
    region.current?.focus()
    let live = true, stream: MediaStream | undefined, lease: string | undefined
    let timer: ReturnType<typeof setTimeout>
    const expires = setTimeout(() => { stop(); setError(translate("Lecture expirée. Réessayez ou utilisez le code manuel.")) }, 300000)
    const frame = document.createElement('canvas')
    function stop() {
      live = false; clearTimeout(timer); clearTimeout(expires);
      stream?.getTracks().forEach(track => track.removeEventListener('ended', ended))
      releaseCamera(stream)
      if (stream && video.current?.srcObject === stream) video.current.srcObject = null
      frame.width = frame.height = 0
      if (lease) releasePending.current = visual.stop(lease).catch(() => {})
    }
    const ended = () => { stop(); setError(translate("Caméra déconnectée ou arrêtée. Réessayez ou utilisez le code manuel.")) }
    const hide = () => { if (document.hidden) { stop(); setError(translate("Lecture interrompue en arrière-plan. Réessayez ou utilisez le code manuel.")) } }
    const leave = () => { if (!stream) return; stop(); setError(translate("Lecture interrompue. Réessayez ou utilisez le code manuel.")) }
    document.addEventListener('visibilitychange', hide)
    window.addEventListener('pagehide', leave)
    window.addEventListener('blur', leave)
    const tick = async () => {
      if (!live || !lease || !video.current) return
      try {
      const v = video.current
      if (v.readyState >= 2 && v.videoWidth && v.videoHeight) {
        const factor = Math.min(1, 640 / Math.max(v.videoWidth, v.videoHeight))
        frame.width = Math.max(1, Math.round(v.videoWidth * factor)); frame.height = Math.max(1, Math.round(v.videoHeight * factor))
        const ctx = frame.getContext('2d', { willReadFrequently: true })
        if (!ctx) throw new Error(translate("Aperçu caméra indisponible. Utilisez le code manuel."))
        {
          ctx.drawImage(v, 0, 0, frame.width, frame.height)
          const rgba = ctx.getImageData(0, 0, frame.width, frame.height)
          const gray = new Uint8Array(frame.width * frame.height)
          for (let i = 0; i < gray.length; i++) gray[i] = (77 * rgba.data[i * 4] + 150 * rgba.data[i * 4 + 1] + 29 * rgba.data[i * 4 + 2]) >>> 8
          const pixels = Array.from(gray)
          try {
            const ticket = await visual.decode(lease, frame.width, frame.height, pixels, operation)
            if (ticket && live) { stop(); if (ticket.type === 'group') groupCallback.current?.(ticket.group); else callback.current(ticket.ticket); return }
          } catch (reason) { if (live) setError(String(reason)) }
          finally { pixels.fill(0); gray.fill(0); rgba.data.fill(0); ctx.clearRect(0, 0, frame.width, frame.height) }
        }
      }
      if (live) timer = setTimeout(() => void tick(), 500)
      } catch (reason) { const wasLive = live; stop(); if (wasLive) setError(cameraError(reason)) }
    }
    void (async () => {
      try {
        const begin = releasePending.current.then(() => live ? visual.begin() : undefined)
        releasePending.current = begin.then(async id => { if (!live && id) await visual.stop(id) }).catch(() => {})
        lease = await begin
        if (!lease) return
        if (!live) { await visual.stop(lease); return }
        stream = await acquireCamera(cameraId || undefined)
        if (!live) { releaseCamera(stream); return }
        stream.getTracks().forEach(track => track.addEventListener('ended', ended))
        const v = video.current
        if (!v) { stop(); return }
        v.srcObject = stream; await v.play()
        if (!live) { stop(); return }
        void listCameras().then(devices => { if (live) setCameras(devices) }).catch(() => {})
        setStatus(translate("Cadrez un seul QR FluxLock. Aucun transfert avant votre confirmation."))
        await tick()
      } catch (reason) { const wasLive = live; stop(); if (wasLive) setError(cameraError(reason)) }
    })()
    return () => { stop(); document.removeEventListener('visibilitychange', hide); window.removeEventListener('pagehide', leave); window.removeEventListener('blur', leave) }
  }, [active, operation, retry, cameraId])
  return <section ref={region} tabIndex={-1} className="workspace-stack" aria-label={translate("Scanner un QR code")}>
    <video ref={video} muted playsInline autoPlay aria-label={translate("Aperçu caméra local")} style={{ width: '100%', maxHeight: 360, objectFit: 'contain' }} />
    {cameras.length > 1 && <div><label htmlFor={cameraSelectorId}>{translate("Caméra")}</label><select id={cameraSelectorId} value={cameraId} onChange={event => setCameraId(event.target.value)}><option value="">{translate("Caméra automatique")}</option>{cameras.map(camera => <option value={camera.id} key={camera.id}>{camera.label}</option>)}</select></div>}
    <p role="status">{status}</p>
    {error && <p role="alert" className="workspace-error">{error}</p>}
    <div className="workspace-actions"><Button variant="secondary" onClick={() => { setError(''); setRetry(retry + 1) }}>{translate("Réessayer la caméra")}</Button>
      <Button variant="secondary" onClick={onCancel}>{translate("Annuler et revenir au code manuel")}</Button></div>
  </section>
}
