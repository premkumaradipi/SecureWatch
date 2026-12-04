import axios from 'axios'

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL || 'http://localhost:8000',
})

export function getApiErrorMessage(error, fallback) {
  if (!error?.response && error?.request) {
    return 'Cannot reach the SecureWatch API. Check that the backend is running and CORS allows this frontend URL.'
  }
  const detail = error?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    const messages = detail.map((item) => {
      const location = Array.isArray(item?.loc)
        ? item.loc.filter((part) => part !== 'body').join('.')
        : ''
      const message = typeof item?.msg === 'string' ? item.msg : 'Invalid value'
      return location ? `${location}: ${message}` : message
    })
    if (messages.length) return messages.join('; ')
  }
  if (detail && typeof detail.message === 'string') return detail.message
  return fallback
}

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('securewatch_token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) localStorage.removeItem('securewatch_token')
    return Promise.reject(error)
  }
)
