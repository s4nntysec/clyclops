import { describe, expect, it } from 'vitest'
import { messages, translate } from './i18n'

describe('i18n', () => {
  it('every language defines exactly the same keys', () => {
    const en = Object.keys(messages.en).sort()
    expect(Object.keys(messages['pt-BR']).sort()).toEqual(en)
  })
  it('no empty strings', () => {
    for (const lang of Object.values(messages)) for (const v of Object.values(lang)) expect(v.trim()).not.toBe('')
  })
  it('falls back to English, then to the key', () => {
    expect(translate('pt-BR', 'nav.audit')).toBe('Auditoria')
    expect(translate('pt-BR', 'nope')).toBe('nope')
  })
})
