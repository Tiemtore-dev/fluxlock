import React from 'react'
import type { LucideIcon } from 'lucide-react'
import { Spinner } from './Spinner'

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger'
type ButtonSize = 'sm' | 'md' | 'lg'
interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  size?: ButtonSize
  icon?: LucideIcon
  iconRight?: LucideIcon
  loading?: boolean
  fullWidth?: boolean
}
export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ variant = 'primary', size = 'md', icon: Icon, iconRight: IconRight, loading, fullWidth, children, disabled, className = '', type = 'button', ...props }, ref) => {
    const iconSize = size === 'lg' ? 18 : 16
    return <button ref={ref} type={type} disabled={disabled || loading} aria-busy={loading || undefined}
      className={`ui-button ui-button-${variant} ui-button-${size}${fullWidth ? ' ui-button-wide' : ''} ${className}`} {...props}>
      {loading ? <Spinner size={iconSize} color="currentColor" /> : Icon ? <Icon size={iconSize} strokeWidth={1.7} aria-hidden="true" /> : null}
      {children}
      {IconRight && !loading && <IconRight size={iconSize} strokeWidth={1.7} aria-hidden="true" />}
    </button>
  },
)
Button.displayName = 'Button'
interface IconButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  icon: LucideIcon
  size?: ButtonSize
  variant?: ButtonVariant
  label: string
}
export const IconButton = React.forwardRef<HTMLButtonElement, IconButtonProps>(
  ({ icon, size = 'md', variant = 'ghost', label, className = '', ...props }, ref) =>
    <Button ref={ref} variant={variant} size={size} icon={icon} aria-label={label} className={`ui-button-square ${className}`} {...props} />,
)
IconButton.displayName = 'IconButton'
