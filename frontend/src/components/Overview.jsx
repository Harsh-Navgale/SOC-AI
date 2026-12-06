import { useEffect, useState } from 'react'
import { getOverviewStats } from '../api.js'
import TrendChart from './charts/TrendChart.jsx'
import BarList from './charts/BarList.jsx'
import { SkeletonKpiRow, SkeletonBlock } from './Skeleton.jsx'
import { useToast } from '../ToastContext.jsx'
import { useLiveEvents } from '../LiveConnectionContext.jsx'
import { IconIncidents, IconClock, IconAlerts, IconHealth, IconQueue, IconExclude } from './icons.jsx'

export default function Overview() {
  const [stats, setStats] = useState(null)
  const [loaded, setLoaded] = useState(false)
  const { showToast } = useToast()

  useEffect(() => {
    const load = () => {
      getOverviewStats()
        .then((res) => setStats(res))
        .catch((err) => {
          if (!loaded) showToast(err.message || 'Could not load overview data.')
        })
        .finally(() => setLoaded(true))
    }
    load()
    // 60s is now just a fallback in case a push is missed — alerts_changed/incidents_changed
    // (below) already fire the instant new data lands, same pattern as AlertsTable/IncidentsList.
    const interval = setInterval(load, 60000)
    return () => clearInterval(interval)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useLiveEvents('alerts_changed', () => {
    getOverviewStats().then(setStats).catch(() => {})
  })
  useLiveEvents('incidents_changed', () => {
    getOverviewStats().then(setStats).catch(() => {})
  })

  if (!loaded || !stats) {
    return (
      <div>
        <SkeletonKpiRow count={6} />
        <div className="chart-grid">
          <div className="chart-card" style={{ gridColumn: '1 / -1' }}>
            <SkeletonBlock height={160} />
          </div>
          {Array.from({ length: 6 }).map((_, i) => (
            <div className="chart-card" key={i}>
              <SkeletonBlock height={120} />
            </div>
          ))}
        </div>
      </div>
    )
  }

  return (
    <div className="content-fade-in">
      <div className="kpi-row">
        <div className="kpi-tile">
          <div className="kpi-icon"><IconIncidents width={16} height={16} /></div>
          <div className="kpi-value">{stats.totalIncidents}</div>
          <div className="kpi-label">Total cases</div>
        </div>
        <div className="kpi-tile kpi-accent-accent">
          <div className="kpi-icon"><IconClock width={16} height={16} /></div>
          <div className="kpi-value">{stats.openCases}</div>
          <div className="kpi-label">Open cases</div>
        </div>
        <div className="kpi-tile kpi-accent-critical">
          <div className="kpi-icon"><IconAlerts width={16} height={16} /></div>
          <div className="kpi-value">{stats.criticalRisk}</div>
          <div className="kpi-label">Critical risk</div>
        </div>
        <div className="kpi-tile kpi-accent-warning">
          <div className="kpi-icon"><IconQueue width={16} height={16} /></div>
          <div className="kpi-value">{stats.pendingReview}</div>
          <div className="kpi-label">Pending AI review</div>
        </div>
        <div className="kpi-tile kpi-accent-good">
          <div className="kpi-icon"><IconHealth width={16} height={16} /></div>
          <div className="kpi-value">{stats.totalAlerts}</div>
          <div className="kpi-label">Alerts ingested</div>
        </div>
        <div className="kpi-tile">
          <div className="kpi-icon"><IconExclude width={16} height={16} /></div>
          <div className="kpi-value">{stats.excludedAlerts}</div>
          <div className="kpi-label">Excluded alerts</div>
        </div>
      </div>

      <div className="chart-grid">
        <div className="chart-card" style={{ gridColumn: '1 / -1' }}>
          <h3>Alert volume</h3>
          <div className="chart-sub">Last 24 hours, hourly</div>
          <TrendChart data={stats.trend} title="Alert volume, last 24 hours, hourly" />
        </div>

        <div className="chart-card">
          <h3>Severity breakdown</h3>
          <div className="chart-sub">Cases by computed risk level</div>
          <BarList items={stats.severityBreakdown} />
        </div>

        <div className="chart-card">
          <h3>Case status</h3>
          <div className="chart-sub">Current workflow state</div>
          <BarList items={stats.caseStatusBreakdown} />
        </div>

        <div className="chart-card">
          <h3>Alert triage</h3>
          <div className="chart-sub">Where recent raw alerts ended up</div>
          <BarList items={stats.alertTriage} />
        </div>

        <div className="chart-card">
          <h3>Top source IPs</h3>
          <div className="chart-sub">By correlated alert count</div>
          <BarList items={stats.topIPs} />
        </div>

        <div className="chart-card">
          <h3>Top rules triggered</h3>
          <div className="chart-sub">Across all cases</div>
          <BarList items={stats.topRules} />
        </div>

        <div className="chart-card">
          <h3>MITRE ATT&CK tactics</h3>
          <div className="chart-sub">Across all cases</div>
          <BarList items={stats.mitre} />
        </div>
      </div>
    </div>
  )
}
