// Module callers may use these adapters. Injection must serialize documentAction
// itself: these adapters intentionally depend on the shared implementation.
import { documentAction, type CardData, type ProfileData } from './document.js'
export { documentAction, type CardData, type ProfileData, type DetectedContext, type DocumentOperation } from './document.js'
export const formAction = (origin: string, credentials?: { username: string; password?: string }, token?: string) => documentAction(origin, 'login', credentials, token)
export const cardFormAction = (origin: string, card?: CardData, token?: string) => documentAction(origin, 'card', card ? { card } : undefined, token)
export const totpFormAction = (origin: string, totp?: string, token?: string) => documentAction(origin, 'totp', totp ? { totp } : undefined, token)
export const profileFormAction = (origin: string, profile?: ProfileData, token?: string) => documentAction(origin, 'profile', profile ? { profile } : undefined, token)
export const inspectFormAction = (origin: string) => documentAction(origin, 'inspect')
export const captureFormAction = (origin: string) => documentAction(origin, 'capture')
