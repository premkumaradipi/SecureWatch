import { describe, expect, it } from 'vitest'
import { getApiErrorMessage } from './api'

describe('getApiErrorMessage', () => {
  it('formats Pydantic validation details without returning an object to React', () => {
    const error = {
      response: {
        data: {
          detail: [
            { loc: ['body', 'email'], msg: 'Invalid email address' },
            { loc: ['body', 'password'], msg: 'Too short' },
          ],
        },
      },
    }

    expect(getApiErrorMessage(error, 'Request failed'))
      .toBe('email: Invalid email address; password: Too short')
  })

  it('uses the server message or a safe fallback', () => {
    expect(getApiErrorMessage({ response: { data: { detail: 'Invalid credentials' } } }, 'Failed'))
      .toBe('Invalid credentials')
    expect(getApiErrorMessage({}, 'Request failed')).toBe('Request failed')
  })

  it('explains when the browser cannot reach the API', () => {
    expect(getApiErrorMessage({ request: {} }, 'Unable to authenticate'))
      .toContain('Check that the backend is running and CORS allows this frontend URL')
  })
})
