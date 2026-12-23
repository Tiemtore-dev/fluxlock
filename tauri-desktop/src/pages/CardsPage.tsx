import { translate } from "../lib/language"
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash2, CreditCard, Eye, EyeOff, Copy } from 'lucide-react'
import { paymentCards, type PaymentCard } from '../lib/vault-service'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Input, Spinner, Badge } from '../design-system/atoms'
import { SearchBar, Modal } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'
import { useClipboard } from '../hooks/useClipboard'
import { useRevealedSecrets } from '../hooks/useRevealedSecrets'

export default function CardsPage() {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const copy = useClipboard()
  const [search, setSearch] = useState('')
  const [showModal, setShowModal] = useState(false)
  const [title, setTitle] = useState('')
  const [cardholderName, setCardholderName] = useState('')
  const [cardNumber, setCardNumber] = useState('')
  const [expMonth, setExpMonth] = useState('')
  const [expYear, setExpYear] = useState('')
  const [cvv, setCvv] = useState('')
  const [notes, setNotes] = useState('')

  function closeEditor() {
    setShowModal(false); setTitle(''); setCardholderName(''); setCardNumber(''); setExpMonth(''); setExpYear(''); setCvv(''); setNotes('')
  }

  const reveals = useRevealedSecrets<{ card_number: string; cvv: string }>()

  const { data: cards = [], isLoading, isError, refetch } = useQuery({
    queryKey: ['payment-cards'],
    queryFn: paymentCards.list,
  })

  const createMut = useMutation({
    mutationFn: () =>
      paymentCards.create({
        title,
        cardholder_name: cardholderName,
        card_number: cardNumber,
        exp_month: expMonth,
        exp_year: expYear,
        cvv,
        notes,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['payment-cards'] })
      setShowModal(false)
      setTitle(''); setCardholderName(''); setCardNumber(''); setExpMonth(''); setExpYear(''); setCvv(''); setNotes('')
      toast(translate("Carte bancaire enregistrée (contrôle Luhn validé)"), 'success')
    },
    onError: (err) => toast(translate("Erreur : ") + String(err), 'error'),
  })

  const deleteMut = useMutation({
    mutationFn: (id: number) => paymentCards.delete(id),
    onSuccess: (_result, id) => {
      reveals.hide(id)
      queryClient.invalidateQueries({ queryKey: ['payment-cards'] })
      toast(translate("Carte bancaire supprimée"), 'success')
    },
    onError: (err) => toast(translate("Erreur : ") + String(err), 'error'),
  })

  const toggleRevealCard = async (card: PaymentCard) => {
    try {
      await reveals.toggle(card.id, () => paymentCards.decryptSecret(card.id))
    } catch {
      toast(translate("Impossible de révéler la carte."), 'error')
    }
  }

  const copyCardNumber = async (card: PaymentCard) => {
    try {
      const cached = reveals.get(card.id) ?? (await paymentCards.decryptSecret(card.id))
      await copy(cached.card_number)
      toast(translate("Numéro de carte copié. Effacement automatique tenté dans 30 s."), 'success')
    } catch {
      toast(translate("La copie a échoué."), 'error')
    }
  }

  const filtered = cards.filter((c) => {
    const q = search.toLowerCase()
    return (
      c.title.toLowerCase().includes(q) ||
      c.cardholder_name.toLowerCase().includes(q) ||
      c.brand.toLowerCase().includes(q) ||
      c.last4.includes(q)
    )
  })

  return (
    <WorkspacePage
      title={translate("Cartes bancaires")}
      description={isError ? translate("Lecture des cartes indisponible.") : translate("{0} carte{1} protégée{2}", cards.length, cards.length === 1 ? '' : 's', cards.length === 1 ? '' : 's')}
      actions={
        <Button icon={Plus} onClick={() => setShowModal(true)}>{translate("Nouvelle carte")}</Button>
      }
    >
      <section className="workspace-panel workspace-stack collection-panel" aria-labelledby="cards-list">
        <h2 id="cards-list">{translate("Cartes enregistrées")}</h2>
        <SearchBar value={search} onChange={setSearch} placeholder={translate("Rechercher par titre, titulaire, réseau ou 4 derniers chiffres…")} />
        {isError ? (
          <div role="alert" className="workspace-stack">
            <p>{translate("Impossible de lire les cartes du coffre.")}</p>
            <Button variant="secondary" onClick={() => void refetch()}>{translate("Réessayer")}</Button>
          </div>
        ) : isLoading ? (
          <p role="status" className="workspace-label">
            <Spinner size={18} />{" " + translate("Chargement…")}</p>
        ) : filtered.length === 0 ? (
          <p className="workspace-empty">{translate("Aucune carte bancaire enregistrée.")}</p>
        ) : (
          <ul className="workspace-list">
            {filtered.map((card) => {
              const revealed = reveals.get(card.id)
              const open = revealed !== undefined || reveals.isPending(card.id)
              return (
                <li key={card.id} className="workspace-row">
                  <div className="workspace-row-copy">
                    <strong>{card.title}</strong>
                    <span>
                      <Badge>{card.brand}</Badge> · {card.cardholder_name} · Exp. {card.exp_month}/{card.exp_year}
                    </span>
                    <span className="font-mono">
                      {revealed ? `${revealed.card_number} (CVV : ${revealed.cvv})` : `•••• •••• •••• ${card.last4}`}
                    </span>
                  </div>
                  <div className="workspace-actions">
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={open ? EyeOff : Eye}
                      onClick={() => void toggleRevealCard(card)}
                    >
                      {open ? translate("Masquer") : translate("Révéler")}
                    </Button>
                    <Button variant="secondary" size="sm" icon={Copy} onClick={() => void copyCardNumber(card)}>{translate("Copier le numéro") + " "}</Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      icon={Trash2}
                      aria-label={translate("Supprimer {0}", card.title)}
                      onClick={() => {
                        if (confirm(translate("Supprimer « {0} » ?", card.title))) deleteMut.mutate(card.id)
                      }}
                    />
                  </div>
                </li>
              )
            })}
          </ul>
        )}
      </section>

      <Modal open={showModal} onClose={() => { if (!createMut.isPending) closeEditor() }} title={translate("Nouvelle carte bancaire")}>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            createMut.mutate()
          }}
          className="flex flex-col gap-4"
        >
          <Input label={translate("Libellé de la carte")} value={title} onChange={(e) => setTitle(e.target.value)} placeholder={translate("Ex: Visa Premier Pro")} required />
          <Input label={translate("Titulaire de la carte")} value={cardholderName} onChange={(e) => setCardholderName(e.target.value)} placeholder={translate("JEAN DUPONT")} required />
          <Input label={translate("Numéro de carte")} value={cardNumber} onChange={(e) => setCardNumber(e.target.value)} placeholder="4532 0151 1283 0366" required />
          <div className="card-expiry-fields">
            <Input label={translate("Mois (MM)")} value={expMonth} onChange={(e) => setExpMonth(e.target.value)} placeholder="08" required />
            <Input label={translate("Année (AAAA)")} value={expYear} onChange={(e) => setExpYear(e.target.value)} placeholder="2029" required />
            <Input label={translate("Cryptogramme (CVV / CVC)")} type="password" value={cvv} onChange={(e) => setCvv(e.target.value)} placeholder="123" required />
          </div>
          <Input label="Notes" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder={translate("Plafond, banque…")} />
          <div className="flex gap-3 pt-2">
            <Button type="submit" fullWidth icon={CreditCard} loading={createMut.isPending}>{translate("Chiffrer et enregistrer")}</Button>
            <Button type="button" variant="secondary" fullWidth disabled={createMut.isPending} onClick={closeEditor}>{translate("Annuler")}</Button>
          </div>
        </form>
      </Modal>
    </WorkspacePage>
  )
}
