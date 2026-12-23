import { translate } from "../lib/language"
import { useEffect, useRef, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Plus, Edit2, Trash2, ShieldCheck, Eye, EyeOff, Copy, MapPin } from 'lucide-react'
import {
  identityDocuments,
  autofillProfiles,
  type IdentityDocument,
  type IssuedSdJwt,
  type AutofillProfile,
} from '../lib/vault-service'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Input, Spinner, Badge } from '../design-system/atoms'
import { SearchBar, Modal } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'
import { useClipboard } from '../hooks/useClipboard'
import { captureVaultContext } from '../lib/vault-context'
import { useRevealedSecrets } from '../hooks/useRevealedSecrets'

const DOC_TYPES: Record<string, string> = {
  cni: 'Carte Nationale d’Identité (CNI)',
  passport: 'Passeport',
  driver_license: 'Permis de conduire',
  eudi_pid: 'Identité numérique (saisie manuelle)',
  health_card: 'Carte Vitale / Santé',
  tax_id: 'Identifiant Fiscal',
}

const ATTESTATION_CLAIMS = [
  ['full_name', 'Nom complet'],
  ['document_number', 'Numéro du document'],
  ['nationality', 'Nationalité'],
  ['birth_date', 'Date de naissance'],
  ['expiry_date', 'Date d’expiration'],
] as const

export default function IdentitiesPage() {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const copy = useClipboard()
  const [search, setSearch] = useState('')
  const [showModal, setShowModal] = useState(false)
  const [docType, setDocType] = useState('cni')
  const [title, setTitle] = useState('')
  const [fullName, setFullName] = useState('')
  const [documentNumber, setDocumentNumber] = useState('')
  const [issuingAuthority, setIssuingAuthority] = useState('')
  const [issueDate, setIssueDate] = useState('')
  const [expiryDate, setExpiryDate] = useState('')
  const [nationality, setNationality] = useState('')
  const [birthDate, setBirthDate] = useState('')
  const [notes, setNotes] = useState('')

  // Autofill Address & Contact Profiles state
  const [showProfileModal, setShowProfileModal] = useState(false)
  const [editingProfile, setEditingProfile] = useState<AutofillProfile | null>(null)
  const [profTitle, setProfTitle] = useState('')
  const [givenName, setGivenName] = useState('')
  const [familyName, setFamilyName] = useState('')
  const [organization, setOrganization] = useState('')
  const [profEmail, setProfEmail] = useState('')
  const [phone, setPhone] = useState('')
  const [streetAddress, setStreetAddress] = useState('')
  const [postalCode, setPostalCode] = useState('')
  const [city, setCity] = useState('')
  const [region, setRegion] = useState('')
  const [country, setCountry] = useState('')

  const resetProfileForm = () => {
    setEditingProfile(null)
    setProfTitle('')
    setGivenName('')
    setFamilyName('')
    setOrganization('')
    setProfEmail('')
    setPhone('')
    setStreetAddress('')
    setPostalCode('')
    setCity('')
    setRegion('')
    setCountry('')
  }
  const openCreateProfile = () => {
    resetProfileForm()
    setShowProfileModal(true)
  }
  const openEditProfile = (profile: AutofillProfile) => {
    setEditingProfile(profile)
    setProfTitle(profile.title)
    setGivenName(profile.given_name || '')
    setFamilyName(profile.family_name || '')
    setOrganization(profile.organization || '')
    setProfEmail(profile.email || '')
    setPhone(profile.phone || '')
    setStreetAddress(profile.street_address || '')
    setPostalCode(profile.postal_code || '')
    setCity(profile.city || '')
    setRegion(profile.region || '')
    setCountry(profile.country || '')
    setShowProfileModal(true)
  }
  const closeProfileModal = () => {
    setShowProfileModal(false)
    resetProfileForm()
  }

  function closeEditor() {
    setShowModal(false); setTitle(''); setFullName(''); setDocumentNumber(''); setIssuingAuthority(''); setIssueDate(''); setExpiryDate(''); setNationality(''); setBirthDate(''); setNotes('')
  }

  const reveals = useRevealedSecrets<string>()
  const [sdJwtResult, setSdJwtResult] = useState<IssuedSdJwt | null>(null)
  const [sdJwtExpiresAt, setSdJwtExpiresAt] = useState<number | null>(null)
  const [claimDocument, setClaimDocument] = useState<IdentityDocument | null>(null)
  const [selectedClaims, setSelectedClaims] = useState<string[]>([])
  const [issuing, setIssuing] = useState(false)
  const [attestationError, setAttestationError] = useState('')
  const attestationRequest = useRef(0)
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      attestationRequest.current++
    }
  }, [])
  function closeAttestation() {
    attestationRequest.current++
    setClaimDocument(null)
    setSelectedClaims([])
    setSdJwtResult(null)
    setSdJwtExpiresAt(null)
    setIssuing(false)
    setAttestationError('')
  }
  useEffect(() => {
    if (sdJwtExpiresAt === null) return
    const expire = () => {
      if (Date.now() >= sdJwtExpiresAt) closeAttestation()
    }
    const timer = window.setTimeout(expire, Math.max(0, sdJwtExpiresAt - Date.now()))
    window.addEventListener('focus', expire)
    document.addEventListener('visibilitychange', expire)
    return () => {
      window.clearTimeout(timer)
      window.removeEventListener('focus', expire)
      document.removeEventListener('visibilitychange', expire)
    }
  }, [sdJwtExpiresAt])

  const { data: docs = [], isLoading } = useQuery({
    queryKey: ['identity-documents'],
    queryFn: identityDocuments.list,
  })

  const { data: profiles = [], isLoading: profilesLoading } = useQuery({
    queryKey: ['autofill-profiles'],
    queryFn: autofillProfiles.list,
  })

  const createMut = useMutation({
    mutationFn: () =>
      identityDocuments.create({
        doc_type: docType,
        title,
        full_name: fullName,
        document_number: documentNumber,
        issuing_authority: issuingAuthority,
        issue_date: issueDate,
        expiry_date: expiryDate,
        nationality,
        birth_date: birthDate,
        notes,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['identity-documents'] })
      setShowModal(false)
      setTitle('')
      setFullName('')
      setDocumentNumber('')
      setIssuingAuthority('')
      setIssueDate('')
      setExpiryDate('')
      setNationality('')
      setBirthDate('')
      setNotes('')
      toast(translate("Document d’identité chiffré et enregistré"), 'success')
    },
    onError: (err) => toast(translate("Erreur : ") + String(err), 'error'),
  })

  const deleteMut = useMutation({
    mutationFn: (id: number) => identityDocuments.delete(id),
    onSuccess: (_result, id) => {
      reveals.hide(id)
      queryClient.invalidateQueries({ queryKey: ['identity-documents'] })
      toast(translate("Document supprimé"), 'success')
    },
    onError: (err) => toast(translate("Erreur : ") + String(err), 'error'),
  })

  const saveProfileMut = useMutation({
    mutationFn: async () => {
      const payload = {
        title: profTitle,
        given_name: givenName,
        family_name: familyName,
        organization,
        email: profEmail,
        phone,
        street_address: streetAddress,
        postal_code: postalCode,
        city,
        region,
        country,
      }
      if (editingProfile) await autofillProfiles.update({ id: editingProfile.id, ...payload })
      else await autofillProfiles.create(payload)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['autofill-profiles'] })
      closeProfileModal()
      toast(editingProfile ? translate("Profil d’adresse mis à jour") : translate("Profil d’adresse chiffré enregistré"), 'success')
    },
    onError: (err) => toast(translate("Erreur : ") + String(err), 'error'),
  })

  const deleteProfileMut = useMutation({
    mutationFn: (id: number) => autofillProfiles.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['autofill-profiles'] })
      toast(translate("Profil d’adresse supprimé"), 'success')
    },
    onError: (err) => toast(translate("Erreur : ") + String(err), 'error'),
  })

  const toggleNumber = async (doc: IdentityDocument) => {
    try {
      await reveals.toggle(doc.id, () => identityDocuments.decryptNumber(doc.id))
    } catch {
      toast(translate("Impossible de révéler le numéro du document."), 'error')
    }
  }

  const issueSelectiveDisclosure = async () => {
    if (!claimDocument || !selectedClaims.length || issuing) return
    const ensureCurrent = captureVaultContext()
    const request = ++attestationRequest.current
    const active = () => mounted.current && request === attestationRequest.current
    setIssuing(true)
    setAttestationError('')
    try {
      const res = await identityDocuments.generateSdJwt(claimDocument.id, selectedClaims)
      ensureCurrent()
      if (!active()) return
      setSdJwtResult(res)
      setSdJwtExpiresAt(Date.now() + 60_000)
      setClaimDocument(null)
      setSelectedClaims([])
      toast(translate("Attestation déclarative générée"), 'success')
    } catch {
      if (active()) setAttestationError(translate("Impossible de générer l’attestation. Vérifiez les attributs et le coffre."))
    } finally {
      if (active()) setIssuing(false)
    }
  }

  const q = search.toLowerCase()
  const filtered = docs.filter((d) => d.title.toLowerCase().includes(q) || d.full_name.toLowerCase().includes(q) || d.doc_type.toLowerCase().includes(q))
  const filteredProfiles = profiles.filter((p) =>
    [p.title, p.given_name, p.family_name, p.organization, p.email, p.city, p.postal_code, p.country]
      .filter(Boolean)
      .some((v) => v!.toLowerCase().includes(q)),
  )

  return (
    <WorkspacePage
      title={translate("Documents d’identité")}
      description={translate("Conservez vos documents, attestations déclaratives et profils d’adresses pour le remplissage navigateur.")}
      actions={
        <>
          <Button variant="secondary" icon={MapPin} onClick={openCreateProfile}>{translate("Nouveau profil d’adresse")}</Button>
          <Button icon={Plus} onClick={() => setShowModal(true)}>{translate("Nouveau document")}</Button>
        </>
      }
    >
      <section className="workspace-panel workspace-stack collection-panel" aria-labelledby="identities-list">
        <h2 id="identities-list">{translate("Pièces d’identité")}</h2>
        <SearchBar value={search} onChange={setSearch} placeholder={translate("Rechercher un document ou un profil d’adresse…")} />
        {isLoading ? (
          <p role="status" className="workspace-label">
            <Spinner size={18} />{" " + translate("Chargement…")}</p>
        ) : filtered.length === 0 ? (
          <p className="workspace-empty">{translate("Aucun document d’identité enregistré.")}</p>
        ) : (
          <ul className="workspace-list">
            {filtered.map((doc) => {
              const num = reveals.get(doc.id)
              const open = num !== undefined || reveals.isPending(doc.id)
              return (
                <li key={doc.id} className="workspace-row">
                  <div className="workspace-row-copy">
                    <strong>{doc.title}</strong>
                    <span>
                      <Badge>{translate(DOC_TYPES[doc.doc_type] || doc.doc_type)}</Badge> · {doc.full_name}
                      {doc.nationality ? ` (${doc.nationality})` : ''}
                    </span>
                    <span className="font-mono">{translate("N° :") + " "}{num ?? '••••••••••••'} {doc.expiry_date ? `· Exp. ${doc.expiry_date}` : ''}
                    </span>
                  </div>
                  <div className="workspace-actions">
                    <Button variant="secondary" size="sm" icon={open ? EyeOff : Eye} onClick={() => void toggleNumber(doc)}>
                      {open ? translate("Masquer N°") : translate("Révéler N°")}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={ShieldCheck}
                      onClick={() => {
                        closeAttestation()
                        setClaimDocument(doc)
                      }}
                    >{translate("Attestation déclarative")}</Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      icon={Trash2}
                      aria-label={translate("Supprimer {0}", doc.title)}
                      onClick={() => {
                        if (confirm(translate("Supprimer « {0} » ?", doc.title))) deleteMut.mutate(doc.id)
                      }}
                    />
                  </div>
                </li>
              )
            })}
          </ul>
        )}
      </section>

      <section className="workspace-panel workspace-stack collection-panel" aria-labelledby="autofill-profiles-list">
        <div className="workspace-actions justify-between">
          <h2 id="autofill-profiles-list">{translate("Profils d’adresses et remplissage web")}</h2>
          <Button variant="secondary" size="sm" icon={Plus} onClick={openCreateProfile}>{translate("Ajouter une adresse")}</Button>
        </div>
        <p className="workspace-label">{translate("Gardez vos coordonnées dans le coffre et choisissez un profil depuis l’extension pour remplir une adresse de livraison ou de facturation.")}</p>
        {profilesLoading ? (
          <p role="status" className="workspace-label">
            <Spinner size={18} />{" " + translate("Chargement des profils…")}</p>
        ) : filteredProfiles.length === 0 ? (
          <p className="workspace-empty">{translate("Aucun profil d’adresse enregistré pour le remplissage automatique.")}</p>
        ) : (
          <ul className="workspace-list">
            {filteredProfiles.map((prof) => {
              const person = [prof.given_name, prof.family_name].filter(Boolean).join(' ')
              const locationLine = [prof.street_address, [prof.postal_code, prof.city].filter(Boolean).join(' '), prof.region, prof.country]
                .filter(Boolean)
                .join(' · ')
              const contactLine = [prof.organization, prof.email, prof.phone].filter(Boolean).join(' · ')
              return (
                <li key={prof.id} className="workspace-row">
                  <div className="workspace-row-copy">
                    <strong>{prof.title}</strong>
                    {person && <span>{person}</span>}
                    {locationLine && <span>{locationLine}</span>}
                    {contactLine && <span>{contactLine}</span>}
                  </div>
                  <div className="workspace-actions">
                    <Button variant="secondary" size="sm" icon={Edit2} onClick={() => openEditProfile(prof)} aria-label={translate("Modifier {0}", prof.title)}>{translate("Modifier")}</Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      icon={Trash2}
                      aria-label={translate("Supprimer {0}", prof.title)}
                      onClick={() => {
                        if (confirm(translate("Supprimer le profil « {0} » ?", prof.title))) deleteProfileMut.mutate(prof.id)
                      }}
                    />
                  </div>
                </li>
              )
            })}
          </ul>
        )}
      </section>

      <Modal open={showModal} onClose={() => { if (!createMut.isPending) closeEditor() }} title={translate("Nouveau document d’identité")}>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            createMut.mutate()
          }}
          className="flex flex-col gap-4"
        >
          <label className="workspace-field">{translate("Type de document")}<select value={docType} onChange={(e) => setDocType(e.target.value)}>
              {Object.entries(DOC_TYPES).map(([k, label]) => (
                <option key={k} value={k}>
                  {translate(label)}
                </option>
              ))}
            </select>
          </label>
          <Input label={translate("Titre")} value={title} onChange={(e) => setTitle(e.target.value)} placeholder={translate("Ex: Passeport Français")} required />
          <Input label={translate("Nom complet du titulaire")} value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Marie Curie" required />
          <Input label={translate("Numéro du document")} value={documentNumber} onChange={(e) => setDocumentNumber(e.target.value)} placeholder="24FR998877" required />
          <div className="form-pair">
            <Input label={translate("Nationalité")} value={nationality} onChange={(e) => setNationality(e.target.value)} placeholder="FRA" />
            <Input label={translate("Date de naissance")} value={birthDate} onChange={(e) => setBirthDate(e.target.value)} placeholder="1990-05-14" />
          </div>
          <div className="form-pair">
            <Input label={translate("Date d’émission")} value={issueDate} onChange={(e) => setIssueDate(e.target.value)} placeholder="2024-01-10" />
            <Input label={translate("Date d’expiration")} value={expiryDate} onChange={(e) => setExpiryDate(e.target.value)} placeholder="2034-01-10" />
          </div>
          <Input label={translate("Autorité émettrice")} value={issuingAuthority} onChange={(e) => setIssuingAuthority(e.target.value)} placeholder={translate("Préfecture de Paris")} />
          <Input label="Notes" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder={translate("Notes additionnelles…")} />
          <div className="flex gap-3 pt-2">
            <Button type="submit" fullWidth loading={createMut.isPending}>{translate("Enregistrer")}</Button>
            <Button type="button" variant="secondary" fullWidth disabled={createMut.isPending} onClick={closeEditor}>{translate("Annuler")}</Button>
          </div>
        </form>
      </Modal>

      <Modal open={showProfileModal} onClose={closeProfileModal} title={editingProfile ? translate("Modifier le profil d’adresse") : translate("Nouveau profil d’adresse")}>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            saveProfileMut.mutate()
          }}
          className="flex flex-col gap-4"
        >
          <Input label={translate("Titre du profil")} value={profTitle} onChange={(e) => setProfTitle(e.target.value)} placeholder={translate("Ex: Domicile, Bureau…")} required />
          <div className="form-pair">
            <Input label={translate("Prénom")} value={givenName} onChange={(e) => setGivenName(e.target.value)} placeholder="Marie" />
            <Input label={translate("Nom de famille")} value={familyName} onChange={(e) => setFamilyName(e.target.value)} placeholder="Curie" />
          </div>
          <Input label={translate("Organisation / Société")} value={organization} onChange={(e) => setOrganization(e.target.value)} placeholder={translate("Institut du Radium")} />
          <div className="form-pair">
            <Input label="Email" type="email" value={profEmail} onChange={(e) => setProfEmail(e.target.value)} placeholder="marie@example.com" />
            <Input label={translate("Téléphone")} type="tel" value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="+33 6 12 34 56 78" />
          </div>
          <Input label={translate("Adresse (numéro et rue)")} value={streetAddress} onChange={(e) => setStreetAddress(e.target.value)} placeholder="1 rue Pierre et Marie Curie" />
          <div className="form-pair">
            <Input label={translate("Code postal")} value={postalCode} onChange={(e) => setPostalCode(e.target.value)} placeholder="75005" />
            <Input label={translate("Ville")} value={city} onChange={(e) => setCity(e.target.value)} placeholder="Paris" />
          </div>
          <div className="form-pair">
            <Input label={translate("Région / Département")} value={region} onChange={(e) => setRegion(e.target.value)} placeholder="Île-de-France" />
            <Input label={translate("Pays (code ISO ou nom)")} value={country} onChange={(e) => setCountry(e.target.value)} placeholder="FR" />
          </div>
          <div className="flex gap-3 pt-2">
            <Button type="submit" fullWidth loading={saveProfileMut.isPending}>
              {editingProfile ? translate("Mettre à jour") : translate("Enregistrer")}
            </Button>
            <Button type="button" variant="secondary" fullWidth onClick={closeProfileModal}>{translate("Annuler")}</Button>
          </div>
        </form>
      </Modal>

      <Modal open={!!claimDocument} onClose={closeAttestation} title={translate("Choisir les attributs à divulguer")}>
        {claimDocument && (
          <form
            className="workspace-stack"
            onSubmit={(event) => {
              event.preventDefault()
              void issueSelectiveDisclosure()
            }}
          >
            <p>{translate("Cette attestation est autoémise à partir de vos saisies. Elle ne certifie ni votre identité ni l’exactitude du document.")}</p>
            <fieldset className="workspace-stack" disabled={issuing}>
              <legend>{translate("Attributs à inclure pour « {0} »", claimDocument.title)}</legend>
              {ATTESTATION_CLAIMS.map(([name, label]) => (
                <label key={name}>
                  <input
                    type="checkbox"
                    checked={selectedClaims.includes(name)}
                    disabled={!claimDocument[name]}
                    onChange={(event) =>
                      setSelectedClaims((previous) => (event.target.checked ? [...previous, name] : previous.filter((entry) => entry !== name)))
                    }
                  />{' '}
                  {translate(label)}
                </label>
              ))}
            </fieldset>
            {attestationError && (
              <p role="alert" className="workspace-error">
                {attestationError}
              </p>
            )}
            <div className="workspace-actions">
              <Button type="submit" disabled={!selectedClaims.length || issuing} loading={issuing}>{translate("Générer l’attestation")}</Button>
              <Button type="button" variant="secondary" onClick={closeAttestation}>{translate("Annuler")}</Button>
            </div>
          </form>
        )}
      </Modal>

      <Modal open={!!sdJwtResult} onClose={closeAttestation} title={translate("Attestation déclarative SD-JWT")}>
        {sdJwtResult && (
          <div className="workspace-stack">
            <p className="text-sm">{translate("Jeton autoémis, signé par une clé éphémère locale. La signature protège les attributs choisis ; elle n’apporte aucune certification d’identité par une autorité. Ce résultat sera masqué après 60 secondes.")}</p>
            <code className="p-3 rounded-lg bg-input border border-bd text-xs break-all block">{sdJwtResult.compact_sd_jwt}</code>
            <Button
              icon={Copy}
              onClick={async () => {
                if (sdJwtExpiresAt === null || Date.now() >= sdJwtExpiresAt) {
                  closeAttestation()
                  return
                }
                try {
                  await copy(sdJwtResult.compact_sd_jwt)
                  toast(translate("Attestation copiée. Effacement automatique tenté dans 30 s."), 'success')
                } catch {
                  toast(translate("La copie a échoué."), 'error')
                }
              }}
            >{translate("Copier l’attestation SD-JWT")}</Button>
          </div>
        )}
      </Modal>
    </WorkspacePage>
  )
}
