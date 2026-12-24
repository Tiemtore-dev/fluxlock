export type CardData = { cardholder_name: string; card_number: string; exp_month: string; exp_year: string; cvv: string; brand?: string }
export type ProfileData = {
  full_name: string
  given_name: string
  family_name: string
  organization: string
  email: string
  phone: string
  street_address: string
  postal_code: string
  city: string
  region: string
  country: string
}
export type MappingRule = { username?: string; password?: string }
export type MappingField = { key: string; label: string; type: string }
export type DocumentOperation = 'mapping_inspect' | 'mapped_login' | 'login' | 'capture' | 'card' | 'generate' | 'totp' | 'profile' | 'inspect'
export type DetectedContext = 'login' | 'totp' | 'generate' | 'card' | 'card_iframe' | 'profile' | 'none'
export type DocumentPayload = { username?: string; password?: string; card?: CardData; totp?: string; profile?: ProfileData; autoSubmit?: boolean }
export type DocumentResult = {
  mode: string
  formToken?: string
  filled?: boolean
  submitted?: boolean
  username?: string
  password?: string
  isNewPassword?: boolean
  generationLength?: number
  detected?: DetectedContext
  mappingFields?: MappingField[]
}

// Serialized by scripting.executeScript. All runtime helpers are local: there
// are no closures, page-world bridges, remote scripts or DOM-visible tokens.
export function documentAction(
  origin: string,
  operation: DocumentOperation,
  payload?: DocumentPayload | null,
  token?: string,
  submitted?: HTMLFormElement | null,
  mapping?: MappingRule,
): DocumentResult {
  if (!isSecureContext || location.protocol !== 'https:' || location.origin !== origin || top !== self) {
    throw new Error('Document ou origine différente')
  }
  type Control = HTMLInputElement | HTMLSelectElement
  type Guard = { token: string; form: HTMLFormElement | null; fields: Control[]; signature: string; created: number }
  const world = globalThis as unknown as {
    __fluxlockForms?: Partial<Record<string, Guard>>
    chrome?: { dom?: { openOrClosedShadowRoot?: (el: Element) => ShadowRoot | null } }
  }
  const guards = (world.__fluxlockForms ||= {})
  const previous = token ? guards[operation] : undefined
  if (token && (previous?.token !== token || Date.now() < previous.created - 1000 || Date.now() - previous.created >= 90000)) {
    delete guards[operation]
    throw new Error('Vérification du formulaire expirée')
  }

  const getShadow = (el: Element): ShadowRoot | null => {
    try {
      return (
        world.chrome?.dom?.openOrClosedShadowRoot?.(el) ??
        (el as Element & { openOrClosedShadowRoot?: ShadowRoot | null }).openOrClosedShadowRoot ??
        el.shadowRoot
      )
    } catch {
      return el.shadowRoot
    }
  }

  const controls: Control[] = []
  const submitButtons: (HTMLButtonElement | HTMLInputElement)[] = []
  const walk = (root: Document | ShadowRoot, depth: number) => {
    if (depth > 8) return
    for (const el of root.querySelectorAll('*')) {
      if (el instanceof HTMLInputElement || el instanceof HTMLSelectElement) {
        controls.push(el)
        if (controls.length > 4096) throw new Error('Formulaire trop volumineux')
        if (el instanceof HTMLInputElement && (el.type === 'submit' || el.type === 'image')) submitButtons.push(el)
      } else if (el instanceof HTMLButtonElement) {
        submitButtons.push(el)
      }
      const shadow = getShadow(el)
      if (shadow) walk(shadow, depth + 1)
    }
  }
  walk(document, 0)

  const parentHost = (node: HTMLElement): HTMLElement | null => {
    if (node.parentElement) return node.parentElement
    const rootNode = node.getRootNode()
    return rootNode instanceof ShadowRoot && rootNode.host instanceof HTMLElement ? rootNode.host : null
  }
  const visible = (el: Control | HTMLButtonElement) => {
    const box = el.getBoundingClientRect()
    if (el.disabled || box.width < 16 || box.height < 10 || box.bottom <= 0 || box.right <= 0 || box.top >= innerHeight || box.left >= innerWidth) {
      return false
    }
    for (let parent: HTMLElement | null = el; parent; parent = parentHost(parent)) {
      const style = getComputedStyle(parent)
      if (style.visibility !== 'visible' || style.display === 'none' || style.pointerEvents === 'none' || Number(style.opacity) < 0.2) {
        return false
      }
    }
    return true
  }

  const all = controls.filter(visible)
  const writable = (el: Control) => !(el instanceof HTMLInputElement && el.readOnly)
  const tokens = (el: Control) => (el.autocomplete || '').toLowerCase().trim().split(/\s+/).filter(Boolean)
  const has = (el: Control, value: string) => tokens(el).includes(value)
  const meaningfulTokens = (el: Control) => tokens(el).filter((t) => !t.startsWith('section-') && !['billing', 'shipping', 'home', 'work', 'on', 'off'].includes(t))
  const section = (el: Control) => tokens(el).filter((t) => t.startsWith('section-') || t === 'billing' || t === 'shipping').join(' ')
  const passwords = all.filter((el): el is HTMLInputElement => el instanceof HTMLInputElement && el.type === 'password')

  const resolveDeepActive = (): Element | null => {
    let cur: Element | null = document.activeElement
    for (let d = 0; d < 8 && cur; d++) {
      const shadow = getShadow(cur)
      if (!shadow?.activeElement) break
      cur = shadow.activeElement
    }
    return cur
  }
  const activeEl = resolveDeepActive()
  const active = activeEl instanceof HTMLInputElement || activeEl instanceof HTMLSelectElement || activeEl instanceof HTMLButtonElement ? activeEl : null
  const activeForm = active && ['INPUT', 'SELECT', 'BUTTON'].includes(active.tagName) ? active.form : undefined

  const hasPaymentIframe = () =>
    Array.from(document.querySelectorAll('iframe')).some((frame) => {
      const box = frame.getBoundingClientRect()
      if (box.width < 40 || box.height < 24 || box.bottom <= 0 || box.right <= 0 || box.top >= innerHeight || box.left >= innerWidth) return false
      const meta = `${frame.src} ${frame.name} ${frame.title} ${frame.id} ${frame.getAttribute('aria-label') || ''}`
      return /(?:stripe\.com|adyen\.com|braintreegateway\.com|checkout\.shopifycs\.com|paypal\.com|squareup\.com|zuora\.com|recurly\.com|mollie\.com|worldpay\.com|cybersource\.com|payzen|systempay|mercannet|__privateStripeFrame|card-number|cc-number|encryptedCardNumber)/iu.test(
        meta,
      )
    })

  const otpPattern = /(?:^|[\s_-])(?:otp|totp|2fa|mfa|two.?factor|one.?time|verification.?code|auth.?code|passcode|code.?2fa|code.?securite)(?:$|[\s_-])/iu
  // Generic one-time-code hints can also describe SMS, recovery or payment
  // codes. Exclude explicit indications before considering a TOTP field.
  const otpMetadata = (el: HTMLInputElement) => `${el.name} ${el.id} ${el.placeholder || ''} ${el.getAttribute('aria-label') || ''} ${Array.from(el.labels || [], label => label.textContent || '').join(' ')}`
  const otpContext = (el: HTMLInputElement) => `${otpMetadata(el)} ${el.form?.name || ''} ${el.form?.id || ''} ${el.form?.getAttribute('aria-label') || ''} ${el.form?.getAttribute('action') || ''}`
  const excludedOtp = (el: HTMLInputElement) => /(?:^|[\s_./-])(?:sms|recovery|backup.?code|transaction|payment|paiement|3d.?secure|3ds|card.?verification|récupération)(?:$|[\s_./-])/iu.test(otpContext(el))
  const isSingleOtpInput = (el: Control): el is HTMLInputElement => {
    if (!(el instanceof HTMLInputElement) || !writable(el)) return false
    if (!['text', 'tel', 'number', 'password'].includes(el.type) || el.maxLength === 1 || excludedOtp(el)) return false
    if (tokens(el).some((t) => t.startsWith('cc-')) || el.getAttribute('role') === 'searchbox') return false
    if (has(el, 'one-time-code')) return true
    if (el.type === 'password') return false
    const mt = meaningfulTokens(el)
    if (mt.length) return false
    return otpPattern.test(otpMetadata(el))
  }
  const findOtpSplitGroup = (pool: Control[]): HTMLInputElement[] => {
    const digits = pool.filter(
      (el): el is HTMLInputElement =>
        el instanceof HTMLInputElement &&
        writable(el) &&
        ['text', 'tel', 'number'].includes(el.type) &&
        el.maxLength === 1 &&
        !excludedOtp(el) &&
        !tokens(el).some((t) => t.startsWith('cc-')) &&
        el.getAttribute('role') !== 'searchbox',
    )
    if (digits.length >= 6 && digits.length <= 8) {
      const forms = new Set(digits.map((d) => d.form))
      if (forms.size === 1 && digits.some(el => has(el, 'one-time-code') || otpPattern.test(otpContext(el)))) return digits
    }
    return []
  }

  const cardMatch = (el: Control, field: string, pattern: RegExp) => {
    const mt = meaningfulTokens(el)
    return mt.length ? mt.includes(field) : pattern.test(`${el.name} ${el.id}`)
  }
  const cardNumberPattern = /(?:^|[\s_-])(?:card.?num(?:ber)?|cc.?num(?:ber)?|pan|numero.?carte)(?:$|[\s_-])/iu
  const cardCscPattern = /(?:^|[\s_-])(?:cvv|cvc|csc|security.?code|cryptogramme)(?:$|[\s_-])/iu

  const profileDefs: [keyof ProfileData, string[], RegExp][] = [
    ['full_name', ['name'], /(?:^|[\s_-])(?:full.?name|nom.?complet)(?:$|[\s_-])/iu],
    ['given_name', ['given-name'], /(?:^|[\s_-])(?:first.?name|given.?name|prenom|prénom)(?:$|[\s_-])/iu],
    ['family_name', ['family-name'], /(?:^|[\s_-])(?:last.?name|family.?name|surname|nom.?famille)(?:$|[\s_-])/iu],
    ['organization', ['organization'], /(?:^|[\s_-])(?:company|organization|organisation|societe|société|entreprise)(?:$|[\s_-])/iu],
    ['email', ['email'], /(?:^|[\s_-])(?:e-?mail|courriel)(?:$|[\s_-])/iu],
    ['phone', ['tel', 'tel-national'], /(?:^|[\s_-])(?:phone|telephone|téléphone|mobile|tel)(?:$|[\s_-])/iu],
    ['street_address', ['street-address', 'address-line1'], /(?:^|[\s_-])(?:street|address(?:.?1|.?line.?1)?|adresse|rue)(?:$|[\s_-])/iu],
    ['postal_code', ['postal-code'], /(?:^|[\s_-])(?:postal.?code|zip(?:.?code)?|postcode|code.?postal|cp)(?:$|[\s_-])/iu],
    ['city', ['address-level2'], /(?:^|[\s_-])(?:city|town|locality|ville|commune)(?:$|[\s_-])/iu],
    ['region', ['address-level1'], /(?:^|[\s_-])(?:state|province|region|région|departement|département)(?:$|[\s_-])/iu],
    ['country', ['country', 'country-name'], /(?:^|[\s_-])(?:country|pays)(?:$|[\s_-])/iu],
  ]
  const matchProfileKey = (el: Control): keyof ProfileData | undefined => {
    if (!writable(el)) return undefined
    if (el instanceof HTMLInputElement && !['text', 'email', 'tel'].includes(el.type)) return undefined
    if (tokens(el).some((t) => t.startsWith('cc-') || ['username', 'current-password', 'new-password', 'one-time-code'].includes(t))) return undefined
    if (el.getAttribute('role') === 'searchbox' || /^(q|query|search|s)$/iu.test(el.name)) return undefined
    const mt = meaningfulTokens(el)
    for (const [key, autoList, fallback] of profileDefs) {
      if (mt.length ? autoList.some((a) => mt.includes(a)) : fallback.test(`${el.name} ${el.id}`)) return key
    }
    return undefined
  }

  if (operation === 'inspect') {
    const singleOtps = all.filter(isSingleOtpInput)
    const splitOtps = findOtpSplitGroup(all)
    const cardNums = all.filter((el) => writable(el) && el instanceof HTMLInputElement && ['text', 'tel'].includes(el.type) && cardMatch(el, 'cc-number', cardNumberPattern))
    const cardCscs = all.filter((el) => writable(el) && el instanceof HTMLInputElement && ['text', 'tel', 'password'].includes(el.type) && cardMatch(el, 'cc-csc', cardCscPattern))
    const newPws = passwords.filter((el) => writable(el) && !el.value && has(el, 'new-password'))
    const loginPws = passwords.filter((el) => writable(el) && !has(el, 'new-password'))
    const profileControls = all.filter((el) => !!matchProfileKey(el))

    const loginUserPattern = /(?:^|[\s_-])(?:user(?:name)?|e-?mail|login|account|identifiant|identifier|courriel|uid|signin)(?:$|[\s_-])/iu
    const isLikelyLoginUser = (el: Control): el is HTMLInputElement =>
      el instanceof HTMLInputElement &&
      writable(el) &&
      ['text', 'email', 'tel'].includes(el.type) &&
      el.getAttribute('role') !== 'searchbox' &&
      !/^(q|query|search|s)$/iu.test(el.name) &&
      !tokens(el).some((t) => t.startsWith('cc-') || t === 'one-time-code') &&
      (has(el, 'username') || el.type === 'email' || has(el, 'email') ||
        loginUserPattern.test(`${el.name} ${el.id} ${el.placeholder || ''} ${el.getAttribute('aria-label') || ''}`))

    if (active instanceof HTMLInputElement || active instanceof HTMLSelectElement) {
      if (singleOtps.includes(active as HTMLInputElement) || splitOtps.includes(active as HTMLInputElement)) return { mode: 'inspect', detected: 'totp' }
      if (cardNums.includes(active) || cardCscs.includes(active)) return { mode: 'inspect', detected: 'card' }
      if (active instanceof HTMLInputElement && active.type === 'password' && has(active, 'new-password') && !active.value) return { mode: 'inspect', detected: 'generate' }
      if (profileControls.includes(active) && profileControls.filter((c) => c.form === active.form).length >= 2 && !loginPws.some((p) => p.form === active.form)) {
        return { mode: 'inspect', detected: 'profile' }
      }
      if (active instanceof HTMLInputElement && (active.type === 'password' || isLikelyLoginUser(active))) {
        return { mode: 'inspect', detected: 'login' }
      }
    }
    if ((singleOtps.length === 1 || splitOtps.length >= 6) && loginPws.length === 0) return { mode: 'inspect', detected: 'totp' }
    if (newPws.length > 0 && loginPws.length === 0) return { mode: 'inspect', detected: 'generate' }
    if (loginPws.length === 1) return { mode: 'inspect', detected: 'login' }
    if (cardNums.length > 0 || (cardCscs.length === 1 && cardCscs[0].form)) return { mode: 'inspect', detected: 'card' }
    if (hasPaymentIframe()) return { mode: 'inspect', detected: 'card_iframe' }
    if (profileControls.length >= 2 && passwords.length === 0) return { mode: 'inspect', detected: 'profile' }
    if (all.some(isLikelyLoginUser)) {
      return { mode: 'inspect', detected: 'login' }
    }
    return { mode: 'inspect', detected: 'none' }
  }

  const mappingKey = (el: HTMLInputElement) => {
    const form = el.form
    const action = new URL(form?.getAttribute('action') || location.href, location.href)
    if (action.origin !== origin || action.username || action.password) return ''
    if (form && form.getAttribute('method')?.toLowerCase() !== 'post'
        && (form.getAttribute('method') !== null || !!form.getAttribute('action') || !!el.name)) return ''
    if (!el.id && !el.name && !el.getAttribute('aria-label')) return ''
    const key = JSON.stringify([location.pathname, form?.id || '', form?.name || '', action.pathname, form?.getAttribute('method') || '', el.id, el.name, el.type, el.autocomplete, el.getAttribute('aria-label') || ''])
    return key.length <= 1024 ? key : ''
  }
  const mappingInputs = () => all.filter((el): el is HTMLInputElement => !Boolean(isSingleOtpInput(el)) && el instanceof HTMLInputElement && writable(el)
      && ['text','email','tel','password'].includes(el.type) && !has(el,'new-password')
      && !has(el,'one-time-code') && !tokens(el).some(t=>t.startsWith('cc-'))
      && !/^(q|query|search|s)$/iu.test(el.name) && el.getAttribute('role') !== 'searchbox')
  const mapped = operation === 'mapping_inspect' || operation === 'mapped_login'
    ? mappingInputs().map(el=>({el,key:mappingKey(el)})).filter(item=>!!item.key) : []
  const unique = mapped.filter(item=>mapped.filter(other=>other.key===item.key).length===1)
  if (operation === 'mapping_inspect') {
    const mappingFields = unique.slice(0,40).map(({el,key})=>({
      key,type:el.type,label:(el.getAttribute('aria-label') || Array.from(el.labels || [], label=>label.textContent || '').join(' ') || el.name || el.id).trim().slice(0,128)
    }))
    return {mode:'mapping_inspect',mappingFields}
  }

  const chooseForm = (eligible: Control[]) => {
    if (previous) return previous.form
    if (submitted) {
      if (!submitted.isConnected) throw new Error('Formulaire absent')
      return submitted
    }
    if (activeForm !== undefined && eligible.some((el) => el.form === activeForm)) return activeForm
    if (activeForm !== undefined && !eligible.length) return activeForm
    const forms = new Set(eligible.map((el) => el.form))
    if (forms.size !== 1) throw new Error('Plusieurs formulaires : choisissez celui à utiliser sur la page')
    return eligible[0]?.form ?? null
  }

  let form: HTMLFormElement | null = null
  let fields: Control[] = []
  let username: HTMLInputElement | undefined
  let password: HTMLInputElement | undefined
  let cardFields: Partial<Record<'number' | 'name' | 'given' | 'family' | 'expiry' | 'month' | 'year' | 'csc' | 'type', Control>> = {}
  let profileFields: Partial<Record<keyof ProfileData, Control>> = {}
  let otpFields: HTMLInputElement[] = []
  let freshPasswords: HTMLInputElement[] = []

  const userField = (within: Control[], capture: boolean) => {
    const users = within.filter(
      (el): el is HTMLInputElement =>
        el instanceof HTMLInputElement &&
        ['text', 'email', 'tel'].includes(el.type) &&
        (capture ? !!el.value.trim() : writable(el)) &&
        el.getAttribute('role') !== 'searchbox' &&
        !/^(q|query|search|s)$/iu.test(el.name) &&
        !has(el, 'one-time-code') &&
        !isSingleOtpInput(el) &&
        !tokens(el).some((t) => t.startsWith('cc-')),
    )
    const explicit = users.filter((el) => has(el, 'username'))
    const preferred = explicit.length
      ? explicit
      : users.filter((el) => has(el, 'email') || el.type === 'email' || /^(user(?:name)?|email|login|account|identifiant)$/iu.test(el.name || el.id))
    const choices = preferred.length ? preferred : users
    if (choices.length > 1) throw new Error('Identifiant ambigu : vérifiez le formulaire')
    return choices[0]
  }

  if (operation === 'mapped_login') {
    if (!mapping || (!mapping.username && !mapping.password) || mapping.username === mapping.password) throw new Error('Association de champs invalide')
    const resolve = (key: string | undefined, role: 'username' | 'password') => {
      if (!key) return undefined
      const field = unique.find(item=>item.key===key)?.el
      if (!field || (role === 'password') !== (field.type === 'password')) throw new Error('Champ associé absent ou modifié')
      return field
    }
    username=resolve(mapping.username,'username')
    password=resolve(mapping.password,'password')
    fields=[username,password].filter((el):el is HTMLInputElement=>!!el)
    form=fields[0].form
    if (fields.some(el=>el.form!==form)) throw new Error('Les champs associés appartiennent à des formulaires différents')
  } else if (operation === 'totp') {
    const singles = all.filter(isSingleOtpInput)
    const focusedSingle = singles.find((el) => el === active)
    if (focusedSingle || singles.length === 1) {
      const targetOtp = (previous?.fields[0] as HTMLInputElement | undefined) || focusedSingle || singles[0]
      if (!targetOtp || !singles.includes(targetOtp)) throw new Error('Champ 2FA absent ou ambigu')
      form = targetOtp.form
      otpFields = [targetOtp]
      fields = [targetOtp]
    } else if (singles.length > 1) {
      throw new Error('Plusieurs champs 2FA ambigus : cliquez dans le champ souhaité')
    } else {
      const scoped = activeForm !== undefined ? all.filter((el) => el.form === activeForm) : all
      const split = findOtpSplitGroup(scoped.length ? scoped : all)
      if (!split.length) throw new Error('Aucun champ de code 2FA détecté sur cette page')
      form = split[0].form
      otpFields = split
      fields = split
    }
  } else if (operation === 'profile') {
    const candidates = all.filter((el) => !!matchProfileKey(el))
    if (!candidates.length) throw new Error('Aucun champ d’adresse ou de profil détecté sur cette page')
    form = chooseForm(candidates)
    const anchor = active && candidates.includes(active as Control) ? (active as Control) : candidates.find((el) => el.form === form)!
    const within = candidates.filter((el) => el.form === form && section(el) === section(anchor))
    for (const el of within) {
      const key = matchProfileKey(el)
      if (!key) continue
      if (profileFields[key]) throw new Error('Plusieurs champs d’adresse ambigus dans le formulaire')
      profileFields[key] = el
    }
    const matchedKeys = Object.keys(profileFields) as (keyof ProfileData)[]
    const hasPostalOrStreet = matchedKeys.includes('street_address') || matchedKeys.includes('postal_code')
    if (matchedKeys.length < 2 && !hasPostalOrStreet) {
      throw new Error('Formulaire d’adresse incomplet ou ambigu')
    }
    fields = profileDefs.map(([k]) => profileFields[k]).filter((el): el is Control => !!el)
  } else if (operation === 'card') {
    const numbers = all.filter(
      (el) => writable(el) && el instanceof HTMLInputElement && ['text', 'tel'].includes(el.type) && cardMatch(el, 'cc-number', cardNumberPattern),
    )
    if (!numbers.length) {
      const cscs = all.filter(
        (el) => writable(el) && el instanceof HTMLInputElement && ['text', 'tel', 'password'].includes(el.type) && cardMatch(el, 'cc-csc', cardCscPattern),
      )
      if (cscs.length === 1 && cscs[0].form) {
        form = cscs[0].form
        cardFields.csc = cscs[0]
        fields = [cscs[0]]
      } else if (!payload && hasPaymentIframe()) {
        return { mode: 'card_iframe' }
      } else {
        throw new Error('Le paiement exige un formulaire POST vérifiable ou un module de paiement reconnu')
      }
    } else {
      form = chooseForm(numbers)
      if (!form) throw new Error('Le paiement exige un formulaire POST vérifiable')
      const chosenNumbers = numbers.filter((el) => el.form === form)
      const bound = previous?.fields[0]
      const focused = chosenNumbers.find((el) => el === active)
      const number = bound || focused || (chosenNumbers.length === 1 ? chosenNumbers[0] : undefined)
      if (!number) throw new Error('Numéro de carte absent ou ambigu')
      const within = all.filter((el) => writable(el) && el.form === form && section(el) === section(number))
      const definitions: [keyof typeof cardFields, string, RegExp][] = [
        ['number', 'cc-number', cardNumberPattern],
        ['name', 'cc-name', /card.?holder|cc.?name|name.?on.?card|titulaire/iu],
        ['given', 'cc-given-name', /cc.?given.?name|card.?first.?name/iu],
        ['family', 'cc-family-name', /cc.?family.?name|card.?last.?name/iu],
        ['expiry', 'cc-exp', /(?:^|[\s_-])(?:cc.?exp|exp.?date|expiry)(?:$|[\s_-])/iu],
        ['month', 'cc-exp-month', /cc.?exp.?month|exp.?month|card.?month/iu],
        ['year', 'cc-exp-year', /cc.?exp.?year|exp.?year|card.?year/iu],
        ['csc', 'cc-csc', cardCscPattern],
        ['type', 'cc-type', /cc.?type|card.?brand|card.?type/iu],
      ]
      for (const [name, field, fallback] of definitions) {
        const found = within.filter((el) => cardMatch(el, field, fallback))
        if (found.length > 1) throw new Error('Plusieurs champs de carte ambigus')
        if (found[0]) cardFields[name] = found[0]
      }
      if (cardFields.number !== number || (cardFields.expiry && (cardFields.month || cardFields.year))) {
        throw new Error('Champs de carte ambigus')
      }
      fields = definitions.map(([name]) => cardFields[name]).filter((el): el is Control => !!el)
    }
  } else {
    const explicitNew = passwords.filter((el) => has(el, 'new-password'))
    const inferredSignup =
      !explicitNew.length &&
      operation === 'generate' &&
      passwords.length >= 2 &&
      passwords.length <= 3 &&
      passwords.every((el) => !has(el, 'current-password') && writable(el) && !el.value)
        ? passwords
        : []
    const eligible =
      operation === 'capture'
        ? passwords.filter((el) => !!el.value)
        : operation === 'generate'
          ? explicitNew.length
            ? explicitNew
            : inferredSignup
          : passwords.filter(writable)
    const userOnly = all.filter((el) => has(el, 'username') || el.type === 'email')
    form = chooseForm(eligible.length ? eligible : userOnly)
    const within = all.filter((el) => el.form === form)
    const pw = passwords.filter((el) => el.form === form)
    const formNew = pw.filter((el) => has(el, 'new-password'))
    freshPasswords =
      formNew.length > 0
        ? formNew
        : operation === 'generate' && pw.length >= 2 && pw.length <= 3 && pw.every((el) => !has(el, 'current-password') && writable(el) && !el.value)
          ? pw
          : []
    username = userField(within, operation === 'capture')
    if (operation === 'login') {
      if (freshPasswords.length || pw.length > 1) throw new Error('Formulaire de connexion ambigu ou de création de mot de passe')
      password = pw.find(writable)
      if (!password && !username) throw new Error('Aucun champ de connexion vérifiable')
      fields = [username, password].filter((el): el is HTMLInputElement => !!el)
    } else if (operation === 'generate') {
      if (!freshPasswords.length || freshPasswords.length > 3 || freshPasswords.some((el) => !writable(el) || !!el.value)) {
        throw new Error('Choisissez des champs new-password encore vides')
      }
      fields = freshPasswords
    } else {
      const chosen = formNew.length ? formNew : pw
      if (!chosen.length || chosen.some((el) => !el.value || el.value !== chosen[0].value || el.value.length > 16384)) {
        throw new Error('Mots de passe ou confirmations ambigus')
      }
      password = chosen[0]
      fields = [...(username ? [username] : []), ...chosen]
    }
  }

  const signature = () => {
    if (previous && (Date.now() < previous.created - 1000 || Date.now() - previous.created >= 90000)) {
      throw new Error('Vérification du formulaire expirée')
    }
    const safeDestination = (value: string) => {
      if (/[\u0000-\u001f\u007f\\]/u.test(value)) return false
      const url = new URL(value || location.href, location.href)
      return url.origin === origin && !url.username && !url.password
    }
    if ((form && !form.isConnected) || fields.some((el) => !el.isConnected || !visible(el) || el.form !== form)) {
      throw new Error('Le formulaire a changé')
    }
    if (form) {
      const rawAction = form.getAttribute('action')
      const rawMethod = form.getAttribute('method')
      const methodOk =
        rawMethod !== null
          ? rawMethod.trim().toLowerCase() === 'post'
          : operation !== 'card' && (rawAction === null || rawAction.trim() === '') && fields.every(el => !el.name)
      if (!safeDestination(rawAction || location.href) || !methodOk) {
        throw new Error('Destination du formulaire refusée')
      }
    }
    const submits = submitButtons.filter((el) => el.form === form)
    for (const el of submits) {
      const action = el.getAttribute('formaction')
      const method = el.getAttribute('formmethod')
      if ((action !== null && !safeDestination(action)) || (method !== null && method.toLowerCase() !== 'post')) {
        throw new Error('Destination du formulaire refusée')
      }
    }
    return JSON.stringify([
      form?.action,
      form?.getAttribute('method'),
      fields.map((el) => [el.name, el.id, el.type, el.autocomplete]),
      submits.map((el) => [el.getAttribute('formaction'), el.getAttribute('formmethod')]),
    ])
  }

  const shape = signature()
  if (
    previous &&
    (previous.form !== form ||
      previous.signature !== shape ||
      fields.length !== previous.fields.length ||
      fields.some((el, i) => el !== previous.fields[i]))
  ) {
    throw new Error('Le formulaire a changé. Recommencez.')
  }

  if (operation === 'capture') {
    const user = username?.value.trim() || ''
    if (user.length > 1024 || /[\u0000-\u001f\u007f]/u.test(user)) throw new Error('Identifiant incompatible')
    return { mode: 'capture', username: user, password: password!.value, isNewPassword: freshPasswords.length > 0 }
  }

  const mode =
    operation === 'card'
      ? 'card'
      : operation === 'totp'
        ? 'totp'
        : operation === 'profile'
          ? 'profile'
          : operation === 'generate'
            ? 'generate'
            : password
              ? 'password'
              : 'username'

  let generationLength: number | undefined
  if (operation === 'generate') {
    const minimum = Math.max(16, ...freshPasswords.map((el) => Math.max(0, el.minLength)))
    const maximum = Math.min(128, ...freshPasswords.map((el) => (el.maxLength > 0 ? el.maxLength : 128)))
    if (minimum > maximum) throw new Error('Les contraintes du site ne permettent pas la génération proposée')
    generationLength = Math.min(maximum, Math.max(32, minimum))
  }

  if (!payload) {
    if (!previous) {
      guards[operation] = {
        token: Array.from(crypto.getRandomValues(new Uint8Array(32)), (n) => n.toString(16).padStart(2, '0')).join(''),
        form,
        fields,
        signature: shape,
        created: Date.now(),
      }
    }
    return { mode, formToken: guards[operation]!.token, ...(generationLength ? { generationLength } : {}) }
  }

  if (!previous) throw new Error('Vérification préalable du formulaire requise')
  const plan: { el: Control; value: string }[] = []

  if (operation === 'totp') {
    const code = payload.totp
    if (!code || !/^\d{6,8}$/u.test(code)) throw new Error('Code 2FA incompatible')
    if (otpFields.length === 1) {
      plan.push({ el: otpFields[0], value: code })
    } else {
      if (otpFields.length !== code.length) throw new Error('Longueur du code 2FA incompatible avec les cases du site')
      for (let i = 0; i < otpFields.length; i++) plan.push({ el: otpFields[i], value: code[i] })
    }
  } else if (operation === 'profile') {
    const prof = payload.profile
    if (!prof) throw new Error('Profil d’adresse absent')
    for (const [key] of profileDefs) {
      const el = profileFields[key]
      const val = (prof[key] || '').trim()
      if (!el || !val) continue
      plan.push({ el, value: val })
    }
    if (!plan.length) throw new Error('Aucune donnée compatible dans ce profil pour ce formulaire')
  } else if (operation === 'card') {
    const card = payload.card
    const cscOnly = !cardFields.number && !!cardFields.csc
    if (cscOnly) {
      if (!card || !/^\d{3,4}$/u.test(card.cvv)) throw new Error('Cryptogramme de carte incompatible')
      plan.push({ el: cardFields.csc!, value: card.cvv })
    } else {
      if (
        !card ||
        !/^\d{12,19}$/u.test(card.card_number) ||
        !/^\d{1,2}$/u.test(card.exp_month) ||
        !/^\d{2}(?:\d{2})?$/u.test(card.exp_year) ||
        !/^\d{0,4}$/u.test(card.cvv) ||
        card.cardholder_name.length > 512
      ) {
        throw new Error('Données de carte incompatibles')
      }
      const mm = card.exp_month.padStart(2, '0')
      const yyyy = card.exp_year.length === 2 ? `20${card.exp_year}` : card.exp_year
      if (+mm < 1 || +mm > 12 || +yyyy < 2000 || +yyyy > 2199) throw new Error('Expiration incompatible')
      const parts = card.cardholder_name.trim().split(/\s+/).filter(Boolean)
      const givenName = parts[0] || ''
      const familyName = parts.length > 1 ? parts.slice(1).join(' ') : ''
      for (const [key, el] of Object.entries(cardFields)) {
        if (!el || (key === 'csc' && !card.cvv) || (key === 'type' && !card.brand)) continue
        if ((key === 'given' && !givenName) || (key === 'family' && !familyName)) continue
        const length = (el as HTMLInputElement).maxLength
        const value =
          key === 'number'
            ? card.card_number
            : key === 'name'
              ? card.cardholder_name
              : key === 'given'
                ? givenName
                : key === 'family'
                  ? familyName
                  : key === 'csc'
                    ? card.cvv
                    : key === 'type'
                      ? card.brand!
                      : key === 'month'
                        ? el.type === 'number'
                          ? String(+mm)
                          : mm
                        : key === 'year'
                          ? length === 2
                            ? yyyy.slice(-2)
                            : yyyy
                          : el.type === 'month'
                            ? `${yyyy}-${mm}`
                            : length === 4
                              ? `${mm}${yyyy.slice(-2)}`
                              : length === 7
                                ? `${mm}/${yyyy}`
                                : `${mm}/${yyyy.slice(-2)}`
        plan.push({ el, value })
      }
    }
  } else if (operation === 'generate') {
    if (!payload.password || payload.password.length < 16 || payload.password.length > 128) {
      throw new Error('Mot de passe généré incompatible')
    }
    for (const el of freshPasswords) plan.push({ el, value: payload.password })
  } else {
    if (typeof payload.username !== 'string' || (password && typeof payload.password !== 'string')) {
      throw new Error('Identifiant ou mot de passe absent')
    }
    if (username) plan.push({ el: username, value: payload.username })
    if (password) plan.push({ el: password, value: payload.password! })
  }

  const resolvedPlan: { el: Control; value: string }[] = []
  for (const item of plan) {
    if (item.el instanceof HTMLSelectElement) {
      const targetLower = item.value.toLowerCase()
      const options = Array.from(item.el.options).filter((option) => {
        if (option.disabled) return false
        if (option.value === item.value) return true
        if (item.el === cardFields.month && option.value === String(+item.value)) return true
        if (item.el === cardFields.year && option.value === item.value.slice(-2)) return true
        if (operation === 'profile' || item.el === cardFields.type) {
          return option.value.trim().toLowerCase() === targetLower || option.text.trim().toLowerCase() === targetLower
        }
        return false
      })
      if (options.length !== 1) {
        if (operation === 'profile' || item.el === cardFields.type) continue
        throw new Error('Sélection incompatible avec le champ')
      }
      resolvedPlan.push({ el: item.el, value: options[0].value })
    } else {
      if ((item.el.maxLength > 0 && item.value.length > item.el.maxLength) || (operation === 'generate' && item.el.minLength > item.value.length)) {
        throw new Error('Longueur incompatible avec le champ')
      }
      resolvedPlan.push(item)
    }
  }
  if (!resolvedPlan.length) throw new Error('Aucun champ compatible à remplir')

  const set = (el: Control, value: string) => {
    const setter = Object.getOwnPropertyDescriptor(
      el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype,
      'value',
    )?.set
    if (!setter) throw new Error('Champ incompatible')
    const tracker = (el as Control & { _valueTracker?: { setValue(v: string): void } })._valueTracker
    tracker?.setValue(el.value)
    setter.call(el, value)
  }

  const written: Control[] = []
  try {
    for (const { el, value } of resolvedPlan) {
      if (!writable(el) || signature() !== shape) throw new Error('Le formulaire a changé')
      set(el, value)
      written.push(el)
      if (el.value !== value) throw new Error('Valeur refusée par le champ')
      el.dispatchEvent(new Event('input', { bubbles: true, composed: true }))
      el.dispatchEvent(new Event('change', { bubbles: true, composed: true }))
    }
    if (signature() !== shape || resolvedPlan.some(({ el, value }) => el.value !== value)) {
      throw new Error('Le formulaire a changé')
    }
    let submittedForm = false
    const shouldAutoSubmit =
      payload.autoSubmit === true &&
      (operation === 'login' || operation === 'mapped_login') &&
      resolvedPlan.some(({ el }) => el === password || (mode === 'username' && el === username))
    if (shouldAutoSubmit) {
      try {
        if (signature() !== shape) throw new Error('Le formulaire a changé')
        const submitsForForm = submitButtons.filter((el) => el.form === form && !el.disabled && el.isConnected && visible(el))
        const explicitSubmit = submitsForForm.find((el) =>
          el instanceof HTMLInputElement ? el.type === 'submit' || el.type === 'image' : el.type === 'submit',
        )
        if (form) {
          if (typeof form.requestSubmit === 'function') {
            if (explicitSubmit) form.requestSubmit(explicitSubmit)
            else form.requestSubmit()
            submittedForm = true
          } else if (explicitSubmit) {
            explicitSubmit.click()
            submittedForm = true
          } else {
            form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
            submittedForm = true
          }
        } else if (explicitSubmit && submitsForForm.length === 1) {
          explicitSubmit.click()
          submittedForm = true
        }
      } catch {
        // Keep the filled credentials intact if the page refuses programmatic submission.
      }
    }
    return {
      filled: true,
      ...(submittedForm ? { submitted: true } : {}),
      mode,
      ...(operation === 'generate' ? { username: username?.value.trim() || '' } : {}),
    }
  } catch (error) {
    for (const el of written) set(el, '')
    throw error
  } finally {
    delete guards[operation]
  }
}
