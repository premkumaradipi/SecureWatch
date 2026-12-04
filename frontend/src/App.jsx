import { useEffect, useState } from 'react'
import { NavLink, Navigate, Route, Routes, useNavigate } from 'react-router-dom'
import {
  Activity, AlertTriangle, Bell, ChevronRight, Download, Eye, EyeOff,
  FileText, LayoutDashboard, LogOut, Search, Settings, Shield, Upload,
  User, Users, Zap
} from 'lucide-react'
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend,
  Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis
} from 'recharts'
import { api, getApiErrorMessage } from './api'

const colors = { blue: '#3B82F6', cyan: '#06B6D4', green: '#22C55E', orange: '#F59E0B', red: '#EF4444' }

function Badge({ value }) {
  const className = String(value).toLowerCase().replace(/\s+/g, '-')
  return <span className={`badge badge-${className}`}>{value}</span>
}

function Login() {
  const navigate = useNavigate()
  const [show, setShow] = useState(false)
  const [register, setRegister] = useState(false)
  const [form, setForm] = useState({ name: '', email: '', password: '' })
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  useEffect(() => { if (localStorage.getItem('securewatch_token')) navigate('/') }, [navigate])

  async function submit(event) {
    event.preventDefault()
    setError('')
    setLoading(true)
    try {
      if (register) await api.post('/api/auth/register', form)
      const response = await api.post('/api/auth/login', { email: form.email, password: form.password })
      localStorage.setItem('securewatch_token', response.data.access_token)
      navigate('/')
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to authenticate'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="login-shell">
      <section className="login-brand">
        <div className="brand-lock"><Shield size={30} /></div>
        <h1>SecureWatch</h1>
        <p>Windows Security Monitoring &amp; Threat Detection</p>
      </section>
      <form className="login-card" onSubmit={submit}>
        <div className="login-heading">
          <p className="eyebrow">SOC ACCESS</p>
          <h2>{register ? 'Create analyst account' : 'Welcome back'}</h2>
        </div>
        {register && <label>Full name<input required minLength={2} value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} /></label>}
        <label>Email address<input type="email" required value={form.email} onChange={e => setForm({ ...form, email: e.target.value })} /></label>
        <label>Password
          <div className="password-field">
            <input type={show ? 'text' : 'password'} required minLength={8} value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} />
            <button type="button" onClick={() => setShow(!show)} aria-label="Toggle password">{show ? <EyeOff size={18} /> : <Eye size={18} />}</button>
          </div>
        </label>
        {error && <div className="error-box">{error}</div>}
        <button className="primary-button" disabled={loading}>{loading ? 'Authenticating...' : register ? 'Create account' : 'Sign in'}</button>
        <button type="button" className="text-button" onClick={() => setRegister(!register)}>{register ? 'Already registered? Sign in' : 'Create the first analyst account'}</button>
      </form>
    </main>
  )
}

function Protected({ children }) {
  return localStorage.getItem('securewatch_token') ? children : <Navigate to="/login" replace />
}

function Layout({ children }) {
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [profile, setProfile] = useState(null)
  useEffect(() => { api.get('/api/auth/me').then(r => setProfile(r.data)).catch(() => {}) }, [])
  const items = [
    ['/', 'Overview', LayoutDashboard], ['/events', 'Security Events', Activity],
    ['/upload', 'Log Upload', Upload], ['/threats', 'Threat Detection', Zap],
    ['/alerts', 'Alerts Center', Bell], ['/incidents', 'Incidents', Shield],
    ['/analytics', 'Analytics', Activity], ['/reports', 'Reports', FileText],
    ['/settings', 'Settings', Settings],
  ]
  function logout() { localStorage.removeItem('securewatch_token'); navigate('/login') }
  return (
    <div className="app-shell">
      <aside className={open ? 'sidebar open' : 'sidebar'}>
        <div className="sidebar-brand"><div className="brand-lock"><Shield size={22} /></div><div><strong>SecureWatch</strong><span>SOC Platform</span></div></div>
        <nav>{items.map(([path, label, Icon]) => <NavLink key={path} to={path} end={path === '/'} onClick={() => setOpen(false)}><Icon size={18} /><span>{label}</span></NavLink>)}</nav>
        <button className="logout" onClick={logout}><LogOut size={18} />Sign out</button>
      </aside>
      <main className="workspace">
        <header className="topbar">
          <button className="menu-button" onClick={() => setOpen(!open)}>☰</button>
          <div className="system-status"><span></span> Monitoring active</div>
          <div className="user-chip"><div className="avatar">{profile?.name?.[0] || 'A'}</div><div><strong>{profile?.name || 'Analyst'}</strong><span>{profile?.role || 'analyst'}</span></div></div>
        </header>
        <div className="page">{children}</div>
      </main>
    </div>
  )
}

function PageHeader({ title, subtitle, action }) {
  return <div className="page-header"><div><p className="eyebrow">SECUREWATCH / SOC</p><h1>{title}</h1>{subtitle && <p>{subtitle}</p>}</div>{action}</div>
}

function Dashboard() {
  const [summary, setSummary] = useState(null)
  const [trends, setTrends] = useState([])
  const [severity, setSeverity] = useState([])
  const [ips, setIps] = useState([])
  const [dateRange, setDateRange] = useState({ start_date: '', end_date: '' })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  async function load() {
    setLoading(true); setError('')
    try {
      const params = Object.fromEntries(Object.entries(dateRange).filter(([, value]) => value))
      const [a, b, c, d] = await Promise.all([
        api.get('/api/dashboard/summary', { params }),
        api.get('/api/dashboard/event-trends', { params: { days: 30, ...params } }),
        api.get('/api/dashboard/severity-distribution', { params }),
        api.get('/api/dashboard/top-ips', { params }),
      ])
      setSummary(a.data); setTrends(b.data); setSeverity(c.data); setIps(d.data)
    } catch (err) { setError(getApiErrorMessage(err, 'Unable to load dashboard')) }
    finally { setLoading(false) }
  }
  useEffect(() => { load() }, [])
  const cards = summary ? [
    ['Total Security Events', summary.total_events, Activity, colors.blue],
    ['Successful Logins', summary.successful_logins, Shield, colors.green],
    ['Failed Logins', summary.failed_logins, AlertTriangle, colors.orange],
    ['Suspicious Activities', summary.suspicious_activities, Zap, colors.cyan],
    ['Critical Alerts', summary.critical_alerts, Bell, colors.red],
    ['Open Incidents', summary.open_incidents, Users, colors.orange],
  ] : []
  return <>
    <PageHeader title="Security Overview" subtitle="Operational summary from uploaded security logs" action={<button className="secondary-button" onClick={load}>Refresh</button>} />
    {error && <div className="error-box">{error}</div>}
    <div className="filters dashboard-filters"><label>From<input type="date" value={dateRange.start_date} onChange={e => setDateRange({ ...dateRange, start_date: e.target.value })}/></label><label>To<input type="date" value={dateRange.end_date} onChange={e => setDateRange({ ...dateRange, end_date: e.target.value })}/></label><button className="secondary-button" onClick={load}>Apply range</button></div>
    {loading ? <div className="loading">Loading security telemetry...</div> : <>
      <div className="kpi-grid">{cards.map(([label, value, Icon, color]) => <article className="kpi-card" key={label}><div className="kpi-icon" style={{ color, background: `${color}18` }}><Icon size={20} /></div><div><span>{label}</span><strong>{value}</strong></div></article>)}</div>
      <div className="chart-grid">
        <article className="panel chart-wide"><div className="panel-heading"><div><span>Event timeline</span><strong>Daily security events</strong></div></div><ResponsiveContainer width="100%" height={260}><AreaChart data={trends}><defs><linearGradient id="eventFill" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor={colors.blue} stopOpacity={0.35}/><stop offset="95%" stopColor={colors.blue} stopOpacity={0}/></linearGradient></defs><CartesianGrid stroke="#273449" strokeDasharray="3 3"/><XAxis dataKey="date" stroke="#94A3B8"/><YAxis stroke="#94A3B8"/><Tooltip/><Area type="monotone" dataKey="events" stroke={colors.blue} fill="url(#eventFill)" /></AreaChart></ResponsiveContainer></article>
        <article className="panel"><div className="panel-heading"><div><span>Alert posture</span><strong>Severity distribution</strong></div></div><ResponsiveContainer width="100%" height={260}><PieChart><Pie data={severity} dataKey="count" nameKey="severity" innerRadius={55} outerRadius={82}>{severity.map((item, i) => <Cell key={item.severity} fill={[colors.red, colors.orange, colors.blue, colors.cyan, colors.green][i % 5]} />)}</Pie><Tooltip/><Legend/></PieChart></ResponsiveContainer></article>
        <article className="panel chart-wide"><div className="panel-heading"><div><span>Network sources</span><strong>Top source IP addresses</strong></div></div><ResponsiveContainer width="100%" height={260}><BarChart data={ips}><CartesianGrid stroke="#273449" strokeDasharray="3 3"/><XAxis dataKey="source_ip" stroke="#94A3B8"/><YAxis stroke="#94A3B8"/><Tooltip/><Bar dataKey="count" fill={colors.cyan} radius={[5,5,0,0]}/></BarChart></ResponsiveContainer></article>
      </div>
    </>}
  </>
}

function UploadPage() {
  const [file, setFile] = useState(null)
  const [status, setStatus] = useState('')
  const [error, setError] = useState('')
  const [uploading, setUploading] = useState(false)
  async function upload() {
    if (!file) return
    setError(''); setStatus(''); setUploading(true)
    const form = new FormData(); form.append('file', file)
    try {
      const r = await api.post('/api/uploads', form, { headers: { 'Content-Type': 'multipart/form-data' } })
      setStatus(`Imported ${r.data.imported_events} events; ${r.data.detected_alerts} alerts detected`)
    } catch (err) { setError(getApiErrorMessage(err, 'Upload failed')) }
    finally { setUploading(false) }
  }
  return <>
    <PageHeader title="Log Upload" subtitle="Import Windows Security CSV or JSON records" />
    <div className="upload-grid">
      <article className="panel upload-drop" onDragOver={e => e.preventDefault()} onDrop={e => { e.preventDefault(); setFile(e.dataTransfer.files[0]) }}>
        <div className="upload-icon"><Upload size={28}/></div>
        <h2>Drop a security log here</h2><p>CSV or JSON · maximum 10 MB</p>
        <input id="log-file" type="file" accept=".csv,.json" onChange={e => setFile(e.target.files[0])} />
        <label className="primary-button" htmlFor="log-file">Select file</label>
        {file && <div className="selected-file"><FileText size={18}/><span>{file.name}</span></div>}
        <button className="secondary-button" onClick={upload} disabled={!file || uploading}>{uploading ? 'Processing...' : 'Upload and analyze'}</button>
        {status && <div className="success-box">{status}</div>}{error && <div className="error-box">{error}</div>}
      </article>
      <article className="panel"><div className="panel-heading"><strong>Synthetic demonstration datasets</strong></div><p>Test data only. Upload either file to see its matching detections.</p><p><code>sample_windows_security_logs.csv</code><br/><a className="text-button" href="/sample_windows_security_logs.csv" download="sample_windows_security_logs.csv">Download standard sample</a></p><p><code>sample_windows_security_logs_critical.csv</code><br/><a className="text-button" href="/sample_windows_security_logs_critical.csv" download="sample_windows_security_logs_critical.csv">Download critical-alert sample</a></p></article>
    </div>
  </>
}

function EventsPage() {
  const [data, setData] = useState({ items: [], total: 0 })
  const [filters, setFilters] = useState({
    search: '', event_id: '', severity: '', login_status: '', start_date: '', end_date: '',
  })
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState(null)
  async function load() {
    setLoading(true)
    setError('')
    const params = Object.fromEntries(Object.entries(filters).filter(([, v]) => v))
    try {
      const r = await api.get('/api/events', { params: { ...params, page, page_size: 25 } })
      setData(r.data)
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to load events'))
    } finally {
      setLoading(false)
    }
  }
  useEffect(() => { load() }, [page])
  async function showDetails(id) {
    try {
      const response = await api.get(`/api/events/${id}`)
      setSelected(response.data)
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to load event details'))
    }
  }
  const pageCount = Math.max(1, Math.ceil(data.total / 25))
  return <>
    <PageHeader title="Security Events" subtitle={`${data.total} normalized events`} />
    <div className="filters">
      <div className="search-box"><Search size={16}/><input placeholder="Search username" value={filters.search} onChange={e => setFilters({ ...filters, search: e.target.value })}/></div>
      <select value={filters.event_id} onChange={e => setFilters({ ...filters, event_id: e.target.value })}><option value="">All Event IDs</option><option value="4624">4624</option><option value="4625">4625</option></select>
      <select value={filters.severity} onChange={e => setFilters({ ...filters, severity: e.target.value })}><option value="">All severities</option><option>Informational</option><option>Low</option><option>Medium</option><option>High</option><option>Critical</option></select>
      <select value={filters.login_status} onChange={e => setFilters({ ...filters, login_status: e.target.value })}><option value="">All statuses</option><option>Success</option><option>Failed</option></select>
      <input aria-label="Start date" type="date" value={filters.start_date} onChange={e => setFilters({ ...filters, start_date: e.target.value })}/>
      <input aria-label="End date" type="date" value={filters.end_date} onChange={e => setFilters({ ...filters, end_date: e.target.value })}/>
      <button className="secondary-button" onClick={() => { setPage(1); load() }}>Apply</button>
    </div>
    {error && <div className="error-box">{error}</div>}
    <div className="panel table-panel">{loading ? <div className="loading">Loading events...</div> : data.items.length === 0 ? <div className="empty-state">No events match these filters.</div> : <table><thead><tr><th>Event ID</th><th>Timestamp</th><th>Username</th><th>Source IP</th><th>Type</th><th>Status</th><th>Severity</th></tr></thead><tbody>{data.items.map(event => <tr key={event.id} onClick={() => showDetails(event.id)} className="clickable-row"><td><strong>{event.event_id}</strong></td><td>{new Date(event.timestamp).toLocaleString()}</td><td>{event.username || '—'}</td><td>{event.source_ip || 'Unavailable'}</td><td>{event.event_type}</td><td><Badge value={event.login_status}/></td><td><Badge value={event.severity}/></td></tr>)}</tbody></table>}</div>
    <div className="pagination"><span>Page {page} of {pageCount}</span><button className="secondary-button" disabled={page <= 1 || loading} onClick={() => setPage(page - 1)}>Previous</button><button className="secondary-button" disabled={page >= pageCount || loading} onClick={() => setPage(page + 1)}>Next</button></div>
    {selected && <div className="modal-backdrop" onClick={() => setSelected(null)}><section className="panel event-modal" role="dialog" aria-modal="true" aria-label="Event details" onClick={e => e.stopPropagation()}><button className="modal-close" onClick={() => setSelected(null)}>Close</button><h2>Windows Event {selected.event_id}</h2><p>{selected.description}</p><div className="detail-grid"><span>Timestamp</span><strong>{new Date(selected.timestamp).toLocaleString()}</strong><span>Username</span><strong>{selected.username || 'Unavailable'}</strong><span>Source IP</span><strong>{selected.source_ip || 'Unavailable'}</strong><span>Status</span><strong>{selected.login_status}</strong></div><h3>Original event data</h3><pre>{JSON.stringify(selected.raw_event, null, 2)}</pre></section></div>}
  </>
}

function ThreatPage() {
  const [rules, setRules] = useState([])
  useEffect(() => { api.get('/api/detection/rules').then(r => setRules(r.data)) }, [])
  return <><PageHeader title="Threat Detection" subtitle="Detection indicators require analyst investigation" /><div className="rule-grid">{rules.map((rule, i) => <article className="panel rule-card" key={rule.name}><div className={`rule-number rule-${i}`}><Zap size={18}/></div><div><Badge value={rule.severity}/><h2>{rule.name}</h2><p>{rule.description}</p></div></article>)}</div></>
}

function AlertsPage() {
  const [data, setData] = useState({ items: [], total: 0 })
  const [filters, setFilters] = useState({ severity: '', status: '', search: '' })
  const [selected, setSelected] = useState(null)
  const [relatedEvents, setRelatedEvents] = useState([])
  const [error, setError] = useState('')
  async function load() {
    setError('')
    try {
      const params = Object.fromEntries(Object.entries(filters).filter(([, value]) => value))
      const r = await api.get('/api/alerts', { params })
      setData(r.data)
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to load alerts'))
    }
  }
  useEffect(() => { load() }, [])
  async function setStatus(id, status, note) {
    try {
      await api.patch(`/api/alerts/${id}/status`, { status, note })
      await load()
      if (selected?.id === id) setSelected({
        ...selected,
        status,
        investigation_notes: note
          ? [...(selected.investigation_notes || []), { note, analyst: 'Current analyst' }]
          : selected.investigation_notes,
      })
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to update alert'))
    }
  }
  async function showDetails(alert) {
    setSelected(alert)
    const ids = [
      ...(alert.evidence?.event_ids || []),
      ...(alert.evidence?.failed_event_ids || []),
      ...(alert.evidence?.success_event_id ? [alert.evidence.success_event_id] : []),
    ]
    try {
      const events = await Promise.all([...new Set(ids)].map(id => api.get(`/api/events/${id}`)))
      setRelatedEvents(events.map(response => response.data))
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to load related events'))
      setRelatedEvents([])
    }
  }
  async function createIncident(alert) {
    try {
      await api.post('/api/incidents', { alert_id: alert.id, title: `Investigate: ${alert.title}`, description: alert.description })
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to create incident'))
    }
  }
  async function addNote(alert) {
    const note = window.prompt('Investigation note')
    if (note?.trim()) await setStatus(alert.id, alert.status, note.trim())
  }
  return <>
    <PageHeader title="Alerts Center" subtitle={`${data.total} security alerts`} />
    <div className="filters"><div className="search-box"><Search size={16}/><input placeholder="Search title or username" value={filters.search} onChange={e => setFilters({ ...filters, search: e.target.value })}/></div><select value={filters.severity} onChange={e => setFilters({ ...filters, severity: e.target.value })}><option value="">All severities</option><option>Low</option><option>Medium</option><option>High</option><option>Critical</option></select><select value={filters.status} onChange={e => setFilters({ ...filters, status: e.target.value })}><option value="">All statuses</option><option>New</option><option>Under Investigation</option><option>Resolved</option><option>False Positive</option></select><button className="secondary-button" onClick={load}>Apply</button></div>
    {error && <div className="error-box">{error}</div>}
    {data.items.length === 0 ? <div className="panel empty-state">No alerts match these filters.</div> : <div className="card-list">{data.items.map(alert => <article className="panel alert-card" key={alert.id}><div className="alert-main"><div className="alert-symbol"><AlertTriangle size={20}/></div><div><div className="alert-title-row"><h2>{alert.title}</h2><Badge value={alert.severity}/></div><p>{alert.description}</p><span>{alert.rule_name} · {alert.username || 'Unknown account'} · {alert.source_ip || 'Source unavailable'}</span><div className="alert-action-links"><button className="text-button" onClick={() => showDetails(alert)}>View evidence</button><button className="text-button" onClick={() => addNote(alert)}>Add investigation note</button></div></div></div><div className="alert-actions"><Badge value={alert.status}/><select value={alert.status} onChange={e => setStatus(alert.id, e.target.value)}><option>New</option><option>Under Investigation</option><option>Resolved</option><option>False Positive</option></select><button className="text-button" onClick={() => createIncident(alert)}>Create incident <ChevronRight size={14}/></button></div></article>)}</div>}
    {selected && <div className="modal-backdrop" onClick={() => setSelected(null)}><section className="panel event-modal" role="dialog" aria-modal="true" aria-label="Alert evidence" onClick={e => e.stopPropagation()}><button className="modal-close" onClick={() => setSelected(null)}>Close</button><p className="eyebrow">{selected.rule_name} · {selected.severity}</p><h2>{selected.title}</h2><p>{selected.description}</p><h3>Evidence</h3><pre>{JSON.stringify(selected.evidence, null, 2)}</pre><h3>Related events</h3>{relatedEvents.length ? relatedEvents.map(event => <div className="related-event" key={event.id}><strong>Event {event.event_id} · {event.login_status}</strong><span>{new Date(event.timestamp).toLocaleString()} · {event.username || 'Unknown user'} · {event.source_ip || 'Source unavailable'}</span></div>) : <p className="muted">No linked event IDs in this alert.</p>}<h3>Investigation notes</h3>{(selected.investigation_notes || []).map((note, i) => <div className="related-event" key={i}><strong>{note.analyst || 'Analyst'}</strong><span>{note.note}</span></div>)}</section></div>}
  </>
}

function IncidentsPage() {
  const [incidents, setIncidents] = useState([])
  const [assignees, setAssignees] = useState([])
  const [selected, setSelected] = useState(null)
  const [error, setError] = useState('')
  async function load() {
    setError('')
    try {
      const [items, people] = await Promise.all([
        api.get('/api/incidents'),
        api.get('/api/incidents/assignees'),
      ])
      setIncidents(items.data)
      setAssignees(people.data)
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to load incidents'))
    }
  }
  useEffect(() => { load() }, [])
  async function update(id, changes) {
    try {
      await api.patch(`/api/incidents/${id}`, changes)
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to update incident'))
    }
  }
  async function addNote(id) {
    const note = window.prompt('Investigation note')
    if (note?.trim()) {
      try {
        await api.post(`/api/incidents/${id}/notes`, { note: note.trim() })
        await load()
      } catch (err) {
        setError(getApiErrorMessage(err, 'Unable to add investigation note'))
      }
    }
  }
  async function showDetails(id) {
    try {
      const response = await api.get(`/api/incidents/${id}`)
      setSelected(response.data)
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to load incident history'))
    }
  }
  return <>
    <PageHeader title="Incident Management" subtitle="Track investigation and resolution history" />
    {error && <div className="error-box">{error}</div>}
    {incidents.length === 0 ? <div className="panel empty-state">No incidents yet. Create an incident from an alert.</div> : <div className="card-list">{incidents.map(item => <article className="panel incident-card" key={item.id}><div><p className="eyebrow">INCIDENT #{item.id}</p><h2>{item.title}</h2><p>{item.description}</p><button className="text-button" onClick={() => showDetails(item.id)}>View notes and history</button></div><div className="incident-actions"><Badge value={item.status}/><select aria-label={`Status for incident ${item.id}`} value={item.status} onChange={e => update(item.id, { status: e.target.value })}><option>Open</option><option>Investigating</option><option>Resolved</option><option>Closed</option></select><select aria-label={`Assignee for incident ${item.id}`} value={item.assigned_to || ''} onChange={e => e.target.value && update(item.id, { assigned_to: Number(e.target.value) })}><option value="">Unassigned</option>{assignees.map(person => <option key={person.id} value={person.id}>{person.name} ({person.role})</option>)}</select><button className="secondary-button" onClick={() => addNote(item.id)}>Add note</button></div></article>)}</div>}
    {selected && <div className="modal-backdrop" onClick={() => setSelected(null)}><section className="panel event-modal" role="dialog" aria-modal="true" aria-label="Incident details" onClick={e => e.stopPropagation()}><button className="modal-close" onClick={() => setSelected(null)}>Close</button><p className="eyebrow">INCIDENT #{selected.incident.id} · {selected.incident.status}</p><h2>{selected.incident.title}</h2><h3>Investigation notes</h3>{selected.incident.investigation_notes.length ? selected.incident.investigation_notes.map((note, i) => <div className="related-event" key={i}><strong>{note.analyst || 'Analyst'}</strong><span>{note.note}</span></div>) : <p className="muted">No investigation notes yet.</p>}<h3>Status history</h3>{selected.history.map(entry => <div className="related-event" key={entry.id}><strong>{entry.from_status || 'Created'} → {entry.to_status}</strong><span>{new Date(entry.created_at).toLocaleString()}</span></div>)}</section></div>}
  </>
}

function AnalyticsPage() {
  const [trends, setTrends] = useState([])
  const [severity, setSeverity] = useState([])
  const [ips, setIps] = useState([])
  const [analytics, setAnalytics] = useState({ top_failed_usernames: [], incident_resolution: [] })
  useEffect(() => {
    Promise.all([
      api.get('/api/dashboard/event-trends?days=30'),
      api.get('/api/dashboard/severity-distribution'),
      api.get('/api/dashboard/top-ips'),
      api.get('/api/dashboard/analytics'),
    ]).then(([a,b,c,d]) => {
      setTrends(a.data); setSeverity(b.data); setIps(c.data); setAnalytics(d.data)
    })
  }, [])
  return <>
    <PageHeader title="Security Analytics" subtitle="Database-backed operational trends" />
    <div className="chart-grid">
      <article className="panel chart-wide"><div className="panel-heading"><strong>Daily successful and failed logins</strong></div><ResponsiveContainer width="100%" height={300}><AreaChart data={trends}><CartesianGrid stroke="#273449" strokeDasharray="3 3"/><XAxis dataKey="date" stroke="#94A3B8"/><YAxis stroke="#94A3B8"/><Tooltip/><Legend/><Area dataKey="successful" stroke={colors.green} fill={colors.green} fillOpacity={0.12}/><Area dataKey="failed" stroke={colors.red} fill={colors.red} fillOpacity={0.15}/></AreaChart></ResponsiveContainer></article>
      <article className="panel"><div className="panel-heading"><strong>Alert severity</strong></div><ResponsiveContainer width="100%" height={300}><PieChart><Pie data={severity} dataKey="count" nameKey="severity" innerRadius={60} outerRadius={90}>{severity.map((item,i)=><Cell key={item.severity} fill={[colors.red,colors.orange,colors.blue,colors.green][i%4]}/>)}</Pie><Tooltip/><Legend/></PieChart></ResponsiveContainer></article>
      <article className="panel chart-wide"><div className="panel-heading"><strong>Top source IP addresses</strong></div><ResponsiveContainer width="100%" height={300}><BarChart data={ips}><CartesianGrid stroke="#273449" strokeDasharray="3 3"/><XAxis dataKey="source_ip" stroke="#94A3B8"/><YAxis stroke="#94A3B8"/><Tooltip/><Bar dataKey="count" fill={colors.cyan} radius={[5,5,0,0]}/></BarChart></ResponsiveContainer></article>
      <article className="panel"><div className="panel-heading"><strong>Failed logins by username</strong></div><ResponsiveContainer width="100%" height={300}><BarChart data={analytics.top_failed_usernames} layout="vertical"><CartesianGrid stroke="#273449" strokeDasharray="3 3"/><XAxis type="number" stroke="#94A3B8"/><YAxis type="category" dataKey="username" width={100} stroke="#94A3B8"/><Tooltip/><Bar dataKey="count" fill={colors.orange} radius={[0,5,5,0]}/></BarChart></ResponsiveContainer></article>
      <article className="panel"><div className="panel-heading"><strong>Incident resolution status</strong></div><ResponsiveContainer width="100%" height={300}><PieChart><Pie data={analytics.incident_resolution} dataKey="count" nameKey="status" innerRadius={55} outerRadius={85}>{analytics.incident_resolution.map((item,i)=><Cell key={item.status} fill={[colors.blue,colors.orange,colors.green,colors.cyan][i%4]}/>)}</Pie><Tooltip/><Legend/></PieChart></ResponsiveContainer></article>
    </div>
  </>
}

function ReportsPage() {
  const [summary, setSummary] = useState(null)
  useEffect(() => { api.get('/api/reports/summary').then(r => setSummary(r.data)) }, [])
  async function download(path, name) {
    try {
      const response = await api.get(path, { responseType: 'blob' })
      const url = URL.createObjectURL(response.data)
      const a = document.createElement('a')
      a.href = url
      a.download = name
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
    } catch (error) {
      window.alert(getApiErrorMessage(error, 'Unable to generate report'))
    }
  }
  return <>
    <PageHeader title="Security Reports" subtitle="Generate analyst-ready CSV and PDF summaries" />
    <div className="report-grid"><article className="panel"><div className="report-icon"><FileText size={24}/></div><h2>CSV Report</h2><p>Flat summary for spreadsheets and evidence review.</p><button className="primary-button" onClick={() => download('/api/reports/export/csv','securewatch-report.csv')}><Download size={16}/>Download CSV</button></article><article className="panel"><div className="report-icon"><FileText size={24}/></div><h2>PDF Report</h2><p>Professional event and alert summary document.</p><button className="primary-button" onClick={() => download('/api/reports/export/pdf','securewatch-report.pdf')}><Download size={16}/>Download PDF</button></article></div>
    {summary && <div className="panel report-summary"><h2>Latest report summary</h2><div className="kpi-grid"><div><span>Total events</span><strong>{summary.total_events}</strong></div><div><span>Successful logins</span><strong>{summary.successful_logins}</strong></div><div><span>Failed logins</span><strong>{summary.failed_logins}</strong></div><div><span>Incidents</span><strong>{summary.incident_count}</strong></div></div></div>}
  </>
}

function SettingsPage() {
  const [settings, setSettings] = useState(null)
  const [trusted, setTrusted] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  useEffect(() => { api.get('/api/settings').then(r => { setSettings(r.data); setTrusted((r.data.trusted_ips || []).join(', ')) }) }, [])
  async function saveDetection(event) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    setError('')
    try {
      await api.patch('/api/settings/detection-rules', { failed_count: Number(form.get('failed_count')), failed_window_minutes: Number(form.get('failed_window_minutes')), sequence_window_minutes: Number(form.get('sequence_window_minutes')) })
      setMessage('Detection thresholds updated')
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to update detection settings'))
    }
  }
  async function saveTrusted() {
    setError('')
    try {
      await api.patch('/api/settings/trusted-ips', { ips: trusted.split(',').map(v => v.trim()).filter(Boolean) })
      setMessage('Trusted IP list updated')
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to update trusted IPs'))
    }
  }
  async function changePassword(event) {
    event.preventDefault()
    const formElement = event.currentTarget
    const form = new FormData(formElement)
    setError('')
    try {
      await api.patch('/api/auth/password', {
        current_password: form.get('current_password'),
        new_password: form.get('new_password'),
      })
      setMessage('Password changed successfully')
      formElement.reset()
    } catch (err) {
      setError(getApiErrorMessage(err, 'Unable to change password'))
    }
  }
  if (!settings) return <div className="loading">Loading settings...</div>
  return <>
    <PageHeader title="Settings" subtitle="Analyst profile and detection configuration" />
    {message && <div className="success-box">{message}</div>}
    {error && <div className="error-box">{error}</div>}
    <div className="settings-grid">
      <article className="panel"><div className="panel-heading"><strong>Analyst profile</strong></div><div className="profile-row"><div className="avatar">{settings.profile.name[0]}</div><div><h2>{settings.profile.name}</h2><p>{settings.profile.email}</p><Badge value={settings.profile.role}/></div></div></article>
      <form className="panel" onSubmit={saveDetection}><div className="panel-heading"><strong>Detection thresholds</strong></div><label>Failed login count<input name="failed_count" type="number" min="2" defaultValue={settings.detection.failed_count}/></label><label>Failure window (minutes)<input name="failed_window_minutes" type="number" min="1" defaultValue={settings.detection.failed_window_minutes}/></label><label>Success sequence window (minutes)<input name="sequence_window_minutes" type="number" min="1" defaultValue={settings.detection.sequence_window_minutes}/></label><button className="primary-button">Save thresholds</button></form>
      <article className="panel"><div className="panel-heading"><strong>Trusted IP addresses</strong></div><label>Comma-separated IP list<textarea value={trusted} onChange={e => setTrusted(e.target.value)} rows={5}/></label><button className="primary-button" onClick={saveTrusted}>Save trusted IPs</button></article>
      <form className="panel" onSubmit={changePassword}><div className="panel-heading"><strong>Change password</strong></div><label>Current password<input name="current_password" type="password" autoComplete="current-password" required/></label><label>New password<input name="new_password" type="password" autoComplete="new-password" minLength="8" required/></label><button className="primary-button">Update password</button></form>
    </div>
  </>
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="*" element={<Protected><Layout>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/upload" element={<UploadPage />} />
          <Route path="/events" element={<EventsPage />} />
          <Route path="/threats" element={<ThreatPage />} />
          <Route path="/alerts" element={<AlertsPage />} />
          <Route path="/incidents" element={<IncidentsPage />} />
          <Route path="/analytics" element={<AnalyticsPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout></Protected>} />
    </Routes>
  )
}
