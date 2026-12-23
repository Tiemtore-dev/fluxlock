import { translate } from "../lib/language"
import { useState, useEffect, useRef } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash2, Clock, Copy, ShieldCheck, RefreshCw, QrCode, Upload } from 'lucide-react'
import { totpAuthenticator, type TotpLiveItem } from '../lib/vault-service'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Input, Spinner, Badge } from '../design-system/atoms'
import { SearchBar, Modal } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'
import { useClipboard } from '../hooks/useClipboard'
import { captureVaultContext } from '../lib/vault-context'

function formatOtpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`
  return code
}

export default function TotpPage() {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const copy = useClipboard()

  const [search, setSearch] = useState('')
  const [showModal, setShowModal] = useState(false)
  const [inputMode, setInputMode] = useState<'manual' | 'uri' | 'migration'>('manual')
  const [issuer, setIssuer] = useState('')
  const [account, setAccount] = useState('')
  const [secretOrUri, setSecretOrUri] = useState('')
  const [algorithm, setAlgorithm] = useState('SHA1')
  const [digits, setDigits] = useState(6)
  const [period, setPeriod] = useState(30)
  const [migrationText, setMigrationText] = useState('')
  const [qrImageBase64, setQrImageBase64] = useState('')
  const [qrFileName, setQrFileName] = useState('')
  const qrInputRef = useRef<HTMLInputElement>(null)
  const [tick, setTick] = useState(0)
  const qrReader = useRef<FileReader>()
  useEffect(() => () => { qrReader.current?.abort() }, [])
  function closeEditor() {
    qrReader.current?.abort(); qrReader.current = undefined
    setShowModal(false); setSecretOrUri(''); setMigrationText(''); setQrImageBase64(''); setQrFileName(''); setIssuer(''); setAccount('')
  }

  const { data: items = [], isLoading, isError, error, refetch } = useQuery({
    queryKey: ['totp-authenticators'],
    queryFn: totpAuthenticator.list,
    retry: false,
  })

  const isCurrent = (item: TotpLiveItem, now = Math.floor(Date.now() / 1000)) =>
    Number.isFinite(item.valid_until_unix) && item.period > 0 &&
    now >= item.valid_until_unix - item.period && now < item.valid_until_unix

  // Use the native validity window, including after suspension or clock changes.
  useEffect(() => {
    const refreshExpired = () => {
      if (!isError && items.some((item) => !isCurrent(item))) {
        void refetch({ cancelRefetch: false })
      }
    }
    refreshExpired()
    const timer = setInterval(() => {
      setTick((t) => t + 1)
      refreshExpired()
    }, 1000)
    return () => clearInterval(timer)
  }, [items, refetch, isError])

  const createMut = useMutation({
    mutationFn: () =>
      totpAuthenticator.create({
        issuer: inputMode === 'manual' ? issuer : undefined,
        account: inputMode === 'manual' ? account : undefined,
        secret_or_uri: secretOrUri.trim(),
        algorithm: inputMode === 'manual' ? algorithm : undefined,
        digits: inputMode === 'manual' ? digits : undefined,
        period: inputMode === 'manual' ? period : undefined,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['totp-authenticators'] })
      queryClient.invalidateQueries({ queryKey: ['passwords'] })
      setShowModal(false)
      setIssuer(''); setAccount(''); setSecretOrUri(''); setAlgorithm('SHA1'); setDigits(6); setPeriod(30)
      toast(translate("Code 2FA TOTP (RFC 6238) enregistré et chiffré"), 'success')
    },
    onError: (err) => toast(translate("Erreur : ") + String(err), 'error'),
  })

  const migrationMut = useMutation({
    mutationFn: () =>
      totpAuthenticator.importBatch({
        raw_input: migrationText.trim() || undefined,
        qr_image_base64: qrImageBase64 || undefined,
      }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['totp-authenticators'] })
      queryClient.invalidateQueries({ queryKey: ['passwords'] })
      setShowModal(false)
      setMigrationText(''); setQrImageBase64(''); setQrFileName('')
      toast(translate("{0} compte(s) 2FA migré(s) et chiffré(s) en Rust", res.imported_count), 'success')
    },
    onError: (err) => toast(translate("Erreur migration : ") + String(err), 'error'),
  })

  const deleteMut = useMutation({
    mutationFn: ({ id, source }: { id: number; source: 'standalone' | 'password' }) =>
      totpAuthenticator.delete(id, source),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['totp-authenticators'] })
      queryClient.invalidateQueries({ queryKey: ['passwords'] })
      toast(translate("Authentificateur TOTP supprimé"), 'success')
    },
    onError: (err) => toast(translate("Erreur : ") + String(err), 'error'),
  })

  const handleQrFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    if (file.size > 15 * 1024 * 1024) {
      toast(translate("L’image dépasse la limite de 15 Mo"), 'error')
      return
    }
    setQrFileName(file.name)
    qrReader.current?.abort()
    const reader = new FileReader()
    qrReader.current = reader
    reader.onload = () => {
      if (qrReader.current === reader && typeof reader.result === 'string') {
        setQrImageBase64(reader.result)
      }
    }
    reader.readAsDataURL(file)
  }

  const filtered = items.filter((item) => {
    const q = search.toLowerCase()
    return item.issuer.toLowerCase().includes(q) || item.account.toLowerCase().includes(q)
  })

  const computeRemaining = (item: TotpLiveItem) => {
    void tick
    const nowSec = Math.floor(Date.now() / 1000)
    return isCurrent(item, nowSec) ? item.valid_until_unix - nowSec : 0
  }

  return (
    <WorkspacePage
      title={translate("Authentificateur 2FA (TOTP)")}
      description={translate("Retrouvez vos codes de vérification. Ils se renouvellent automatiquement sur cet appareil.")}
      actions={
        <>
          <Button variant="secondary" icon={RefreshCw} onClick={() => void refetch()}>{translate("Actualiser")}</Button>
          <Button
            variant="secondary"
            icon={QrCode}
            onClick={() => {
              setInputMode('migration')
              setShowModal(true)
            }}
          >{translate("Migrer / Scanner QR Code")}</Button>
          <Button
            icon={Plus}
            onClick={() => {
              setInputMode('manual')
              setShowModal(true)
            }}
          >{translate("Ajouter un code 2FA")}</Button>
        </>
      }
    >
      <section className="workspace-panel workspace-stack totp-guide" aria-labelledby="totp-guide-title">
        <details className="workspace-details">
          <summary id="totp-guide-title">{translate("Ajouter un compte ou migrer depuis Google Authenticator")}</summary>
          <div className="workspace-stack text-sm mt-2">
            <p>
              <strong>{translate("Depuis Google Authenticator.")}</strong>{" " + translate("Ouvrez") + " "}<em>{translate("Menu → Transférer des comptes → Exporter des comptes")}</em>{translate(". Faites une capture du QR code, puis utilisez") + " "}<strong>{translate("Migrer / Scanner QR Code")}</strong>{" " + translate("pour l’importer dans le coffre.")}</p>
            <p>
              <strong>{translate("Depuis un site.")}</strong>{" " + translate("Faites une capture du QR code de configuration ou copiez sa clé. Choisissez") + " "}<strong>{translate("Ajouter un code 2FA")}</strong>{translate(", puis l’onglet correspondant à ce que vous avez copié.")}</p>
          </div>
        </details>
      </section>

      <section className="workspace-panel workspace-stack collection-panel" aria-labelledby="totp-list">
        <h2 id="totp-list">{translate("Codes 2FA actifs (")}{items.length})</h2>
        <SearchBar value={search} onChange={setSearch} placeholder={translate("Rechercher un service (GitHub, AWS, Google) ou un compte…")} />
        {isLoading ? (
          <p role="status" className="workspace-label">
            <Spinner size={18} />{" " + translate("Chargement des codes…")}</p>
        ) : isError ? (
          <p role="alert" className="workspace-empty">{String(error)}</p>
        ) : filtered.length === 0 ? (
          <p className="workspace-empty">{translate("Aucun code 2FA TOTP configuré. Cliquez sur « Migrer / Scanner QR Code » ou « Ajouter un code 2FA ».")}</p>
        ) : (
          <ul className="workspace-list">
            {filtered.map((item) => {
              const remaining = computeRemaining(item)
              const urgent = remaining <= 5
              return (
                <li key={`${item.source}-${item.id}`} className="workspace-row">
                  <div className="workspace-row-copy">
                    <strong>{item.issuer}</strong>
                    {item.account && <span>{item.account}</span>}
                    <span>
                      <Badge>{item.algorithm}</Badge> · {item.digits}{" " + translate("chiffres ·")}{' '}
                      {item.source === 'password' ? translate("Lié à un identifiant du coffre") : translate("Authentificateur dédié")}
                    </span>
                  </div>
                  <div className="workspace-secret flex items-center gap-3">
                    <code
                      className="totp-code"
                      style={{ color: urgent ? 'var(--warning)' : 'var(--accent-text)' }}
                    >
                      {remaining > 0 ? formatOtpCode(item.code) : 'Actualisation…'}
                    </code>
                    <span
                      className="font-mono text-xs flex items-center gap-1"
                      style={{ color: urgent ? 'var(--warning)' : 'var(--text-secondary)' }}
                      title={translate("Secondes restantes avant rotation RFC 6238")}
                    >
                      <Clock size={14} /> {remaining}s
                    </span>
                  </div>
                  <div className="workspace-actions">
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={Copy}
                      disabled={remaining === 0}
                      onClick={async () => {
                        if (!isCurrent(item)) { void refetch({ cancelRefetch: false }); return }
                        const current = captureVaultContext()
                        try {
                          await copy(item.code)
                          current()
                          toast(translate("Code copié — effacement demandé après 30 s"), 'success')
                        } catch {
                          toast(translate("La copie du code a échoué."), 'error')
                        }
                      }}
                    >{translate("Copier le code")}</Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      icon={Trash2}
                      aria-label={translate("Supprimer {0}", item.issuer)}
                      onClick={() => {
                        if (confirm(translate("Supprimer le code 2FA pour « {0} » ?", item.issuer))) {
                          deleteMut.mutate({ id: item.id, source: item.source })
                        }
                      }}
                    />
                  </div>
                </li>
              )
            })}
          </ul>
        )}
      </section>

      <Modal open={showModal} onClose={() => { if (!createMut.isPending && !migrationMut.isPending) closeEditor() }} title={translate("Ajouter un code de vérification")} width={620}>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (inputMode === 'migration') {
              migrationMut.mutate()
            } else {
              createMut.mutate()
            }
          }}
          className="flex flex-col gap-4"
        >
          <div className="workspace-segments" role="group" aria-label={translate("Mode de saisie de la graine TOTP")}>
            <button
              type="button"
              aria-pressed={inputMode === 'manual'}
              onClick={() => setInputMode('manual')}
            >{translate("Clé Base32")}</button>
            <button
              type="button"
              aria-pressed={inputMode === 'uri'}
              onClick={() => setInputMode('uri')}
            >{translate("URL otpauth://")}</button>
            <button
              type="button"
              aria-pressed={inputMode === 'migration'}
              onClick={() => setInputMode('migration')}
            >{translate("QR code ou migration")}</button>
          </div>

          {inputMode === 'manual' ? (
            <>
              <Input
                label="Service"
                value={issuer}
                onChange={(e) => setIssuer(e.target.value)}
                placeholder={translate("Ex: GitHub, Google, AWS, Binance…")}
                required
              />
              <Input
                label={translate("Compte ou adresse email")}
                value={account}
                onChange={(e) => setAccount(e.target.value)}
                placeholder={translate("Ex: alice@example.com")}
              />
              <Input
                label={translate("Clé de configuration (sous le QR code)")}
                value={secretOrUri}
                onChange={(e) => setSecretOrUri(e.target.value)}
                placeholder={translate("Ex: JBSWY3DPEHPK3PXP")}
                required
              />
              <div className="grid grid-cols-3 gap-3">
                <label className="workspace-field">{translate("Algorithme HMAC")}<select value={algorithm} onChange={(e) => setAlgorithm(e.target.value)}>
                    <option value="SHA1">SHA-1 (Standard)</option>
                    <option value="SHA256">SHA-256</option>
                    <option value="SHA512">SHA-512</option>
                  </select>
                </label>
                <label className="workspace-field">{translate("Chiffres")}<select value={digits} onChange={(e) => setDigits(Number(e.target.value))}>
                    <option value={6}>{translate("6 chiffres")}</option>
                    <option value={8}>{translate("8 chiffres")}</option>
                  </select>
                </label>
                <Input
                  label={translate("Période (sec)")}
                  type="number"
                  value={String(period)}
                  onChange={(e) => setPeriod(Number(e.target.value) || 30)}
                />
              </div>
            </>
          ) : inputMode === 'uri' ? (
            <Input
              label={translate("Collez toute l’URL otpauth://totp/…")}
              value={secretOrUri}
              onChange={(e) => setSecretOrUri(e.target.value)}
              placeholder="otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
              required
            />
          ) : (
            <div className="workspace-stack">
              <div className="rounded-lg p-3 border border-bd bg-input flex flex-col gap-2">
                <p className="text-sm font-medium text-tx-secondary">{translate("Importer une image de QR code")}</p>
                <div className="flex items-center gap-3 flex-wrap">
                  <Button
                    type="button"
                    variant="secondary"
                    icon={Upload}
                    onClick={() => qrInputRef.current?.click()}
                  >{translate("Choisir une capture d’écran / image QR Code")}</Button>
                  <input
                    ref={qrInputRef}
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/heic,image/bmp,image/tiff"
                    onChange={handleQrFileChange}
                    hidden
                  />
                  {qrFileName && <span className="text-xs font-mono">{qrFileName}{" " + translate("(prêt à décoder en RAM)")}</span>}
                </div>
              </div>

              <div>
                <label htmlFor="totp-migration-textarea" className="block text-xs font-medium text-tx-secondary uppercase mb-1">{translate("Ou coller un lien Google Authenticator ou des liens otpauth://")}</label>
                <textarea
                  id="totp-migration-textarea"
                  rows={4}
                  value={migrationText}
                  onChange={(e) => setMigrationText(e.target.value)}
                  placeholder={"otpauth-migration://offline?data=...\nou\notpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"}
                  className="w-full bg-input border border-bd rounded-lg px-3 py-2.5 text-tx-primary font-mono text-xs outline-none resize-y focus:border-accent"
                />
              </div>
            </div>
          )}

          <div className="flex gap-3 pt-2">
            <Button
              type="submit"
              fullWidth
              icon={ShieldCheck}
              loading={createMut.isPending || migrationMut.isPending}
              disabled={inputMode === 'migration' && !qrImageBase64 && !migrationText.trim()}
            >
              {inputMode === 'migration'
                ? translate("Importer dans le coffre")
                : translate("Enregistrer le code 2FA")}
            </Button>
            <Button type="button" variant="secondary" fullWidth disabled={createMut.isPending || migrationMut.isPending} onClick={closeEditor}>{translate("Annuler")}</Button>
          </div>
        </form>
      </Modal>
    </WorkspacePage>
  )
}
