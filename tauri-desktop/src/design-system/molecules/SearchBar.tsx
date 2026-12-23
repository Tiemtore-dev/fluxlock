import { translate } from "../../lib/language"
import { Search, X } from 'lucide-react'
interface SearchBarProps { value: string; onChange: (value: string) => void; placeholder?: string }
export function SearchBar({ value, onChange, placeholder = 'Rechercher…' }: SearchBarProps) {
  return <div className="ui-search" role="search">
    <Search size={18} strokeWidth={1.65} aria-hidden="true" />
    <input type="search" aria-label={placeholder.replace(/…$/, '')} value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} />
    {value && <button type="button" className="ui-input-icon" aria-label={translate("Effacer la recherche")} onClick={() => onChange('')}><X size={16} aria-hidden="true" /></button>}
  </div>
}
