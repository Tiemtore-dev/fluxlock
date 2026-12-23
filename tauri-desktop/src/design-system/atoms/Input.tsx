import { translate } from "../../lib/language"
import React from 'react'
import type { LucideIcon } from 'lucide-react'
interface InputProps extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'size'> {
  label?: string
  error?: string
  hint?: string
  icon?: LucideIcon
  iconRight?: LucideIcon
  onIconRightClick?: () => void
  iconRightLabel?: string
  size?: 'sm' | 'md' | 'lg'
  fullWidth?: boolean
}
export const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ label, error, hint, icon: Icon, iconRight: IconRight, onIconRightClick, iconRightLabel = translate("Afficher ou masquer le mot de passe"), size = 'md', fullWidth = true, style, id, className = '', ...props }, ref) => {
    const generatedId = React.useId()
    const inputId = id || generatedId
    const description = [props['aria-describedby'], error || hint ? `${inputId}-hint` : undefined].filter(Boolean).join(' ') || undefined
    return <div className={`ui-input ui-input-${size}`} style={fullWidth ? undefined : { width: 'auto' }}>
      {label && <label htmlFor={inputId}>{label}</label>}
      <div className="ui-input-control">
        {Icon && <Icon size={17} strokeWidth={1.7} aria-hidden="true" />}
        <input {...props} ref={ref} id={inputId} className={className} style={style}
          aria-invalid={error ? true : props['aria-invalid']} aria-describedby={description} />
        {IconRight && onIconRightClick && <button type="button" className="ui-input-icon" disabled={props.disabled}
          onClick={onIconRightClick} aria-label={iconRightLabel}><IconRight size={18} strokeWidth={1.7} aria-hidden="true" /></button>}
      </div>
      {(error || hint) && <span id={`${inputId}-hint`} className={`ui-input-hint${error ? ' ui-input-error' : ''}`}>{error || hint}</span>}
    </div>
  },
)
Input.displayName = 'Input'
