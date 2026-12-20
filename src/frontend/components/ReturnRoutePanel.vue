<template>
  <template v-if="items.length > 0">
    <!-- 首页卡片固定三行列表模式（与上方三网延迟区块左对齐、无双重边框、高度统一） -->
    <div
      v-if="variant === 'card' || variant === 'ring'"
      :class="['return-route-card', { 'return-route-card-ring': variant === 'ring' }]"
    >
      <div
        v-for="item in items"
        :key="item.key"
        class="return-route-row"
        :class="item.toneClass"
        :title="item.tooltip"
      >
        <span class="return-route-carrier">{{ item.carrierLabel }}</span>
        <span class="return-route-line">{{ item.cardLine }}</span>
        <span v-if="item.detour" class="return-route-detour-tag">绕路</span>
      </div>
    </div>

    <!-- 服务器详情页完整模式 -->
    <div v-else class="chart-card full-width return-route-detail-card">
      <div class="chart-card-header">
        <span class="chart-title">
          <span class="chart-title-icon">▸</span>
          {{ titleText }}
        </span>
        <div class="chart-header-actions">
          <span v-if="updatedAtText" class="return-route-updated">{{ updatedAtText }}</span>
        </div>
      </div>

      <div class="return-route-accordion" role="list" :aria-label="titleText">
        <details
          v-for="item in items"
          :key="item.key"
          class="return-route-item"
          role="listitem"
        >
          <summary class="return-route-summary">
            <span class="return-route-carrier-badge" :class="'carrier-' + item.key">{{ item.carrierLabel }}</span>
            <span class="return-route-line-badge" :class="item.toneClass">{{ item.line }}</span>
            <span v-if="item.detour" class="return-route-detour-pill">{{ item.detourReason || '绕路' }}</span>
            <span v-if="item.asPathText" class="return-route-as-path">{{ item.asPathText }}</span>
            <span v-if="item.rtt !== null" class="return-route-rtt">{{ item.rtt }}ms</span>
          </summary>

          <div class="return-route-body">
            <div v-if="item.target" class="return-route-target">
              Target: <code>{{ item.target }}</code>
            </div>

            <div
              v-if="item.hops.length > 0"
              tabindex="0"
              role="region"
              :aria-label="item.carrierLabel + ' ' + titleText"
              class="route-table-wrapper"
            >
              <table class="route-hop-table">
                <thead>
                  <tr>
                    <th scope="col">#</th>
                    <th scope="col">IP</th>
                    <th scope="col">ASN</th>
                    <th scope="col">线路 / 运营商</th>
                    <th scope="col">RTT</th>
                    <th scope="col">丢包</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="hop in item.hops" :key="item.key + '-' + hop.hop + '-' + hop.ip">
                    <th scope="row" class="hop-col-num">{{ hop.hop }}</th>
                    <td class="hop-col-ip" data-label="IP">{{ hop.ip }}</td>
                    <td class="hop-col-asn" data-label="ASN">{{ hop.asn || '-' }}</td>
                    <td class="hop-col-name" data-label="线路 / 运营商">{{ hop.name || '-' }}</td>
                    <td class="hop-col-rtt" data-label="RTT">{{ hop.rtt !== null ? hop.rtt + 'ms' : '-' }}</td>
                    <td
                      class="hop-col-loss"
                      :class="{ 'hop-loss-high': hop.loss >= 20, 'hop-loss-mid': hop.loss > 0 && hop.loss < 20 }"
                      data-label="丢包"
                    >{{ hop.loss }}%</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div v-else class="return-route-empty">No hop details reported</div>
          </div>
        </details>
      </div>
    </div>
  </template>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  routeData: {
    type: Object,
    default: null
  },
  variant: {
    type: String,
    default: 'card',
    validator: value => ['card', 'ring', 'detail'].includes(value)
  },
  carrierLabels: {
    type: Object,
    default: () => ({ ct: '电信', cu: '联通', cm: '移动' })
  },
  titleText: {
    type: String,
    default: '三网回程路由'
  }
})

const CARRIER_ORDER = ['ct', 'cu', 'cm']
const PREMIUM_ASNS = new Set(['AS4809', 'AS23764', 'AS9929', 'AS10099', 'AS58807'])

function resolveToneClass(info) {
  if (info.detour) return 'tone-detour'
  if (PREMIUM_ASNS.has(info.backbone_asn)) return 'tone-premium'
  if (info.transit) return 'tone-transit'
  return 'tone-direct'
}

const updatedAtText = computed(() => {
  const ts = Number(props.routeData?.updated_at || 0)
  if (!Number.isFinite(ts) || ts <= 0) return ''
  try {
    return new Date(ts).toLocaleString(undefined, {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    })
  } catch (_) {
    return ''
  }
})

const items = computed(() => {
  const routes = props.routeData?.routes
  if (!routes || typeof routes !== 'object') return []

  const list = []
  for (const key of CARRIER_ORDER) {
    const info = routes[key]
    if (!info || typeof info !== 'object') continue
    const line = String(info.line || info.backbone || '').trim()
    if (!line) continue

    const carrierLabel = props.carrierLabels?.[key] || (key === 'ct' ? '电信' : key === 'cu' ? '联通' : '移动')
    const rtt = Number.isFinite(Number(info.rtt)) ? Number(info.rtt) : null
    const asPath = Array.isArray(info.as_path) ? info.as_path : []
    const hops = Array.isArray(info.hops) ? info.hops : []
    const asPathText = asPath
      .map(step => step.asn ? `${step.name}(${step.asn})` : step.name)
      .filter(Boolean)
      .join(' → ')

    const tooltipParts = [`${carrierLabel}: ${line}`]
    if (info.detour && info.detour_reason) tooltipParts.push(info.detour_reason)
    if (rtt !== null) tooltipParts.push(`${rtt}ms`)
    if (updatedAtText.value) tooltipParts.push(`更新 ${updatedAtText.value}`)

    const cardLine = line.startsWith(carrierLabel) && line.length > carrierLabel.length
      ? line.slice(carrierLabel.length).trim()
      : line

    list.push({
      key,
      carrierLabel,
      line,
      cardLine,
      detour: info.detour === true,
      detourReason: String(info.detour_reason || '').trim(),
      rtt,
      target: String(info.target || '').trim(),
      asPathText,
      hops,
      toneClass: resolveToneClass(info),
      tooltip: tooltipParts.join(' | ')
    })
  }
  return list
})
</script>

<style scoped>
.return-route-card {
  display: flex;
  flex-direction: column;
  gap: 3px;
  margin-top: 6px;
  padding: 7px 8px;
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
  border-radius: 4px;
}

.return-route-card-ring {
  margin-top: 10px;
  padding: 7px 0 0;
  background: transparent;
  border: 0;
  border-top: 1px dashed var(--border-color);
  border-radius: 0;
}

.return-route-row {
  display: grid;
  grid-template-columns: 2.6em minmax(0, 1fr) auto;
  align-items: center;
  gap: 6px;
  min-height: 17px;
  font-size: 10.5px;
  line-height: 1.4;
}

.return-route-carrier {
  color: var(--text-secondary);
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.return-route-line {
  min-width: 0;
  font-size: 11px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.return-route-detour-tag {
  flex-shrink: 0;
  padding: 0 5px;
  border-radius: 3px;
  font-size: 9.5px;
  font-weight: 600;
  line-height: 16px;
  color: var(--accent-red);
  background: color-mix(in srgb, var(--accent-red) 12%, transparent);
}

.tone-premium .return-route-line,
.return-route-line-badge.tone-premium {
  color: var(--accent-green);
}

.tone-direct .return-route-line,
.return-route-line-badge.tone-direct {
  color: var(--accent-blue);
}

.tone-transit .return-route-line,
.return-route-line-badge.tone-transit {
  color: var(--text-primary);
}

.tone-detour .return-route-line,
.return-route-line-badge.tone-detour {
  color: var(--accent-red);
}

.return-route-updated {
  font-size: 11px;
  color: var(--text-secondary);
}

.return-route-accordion {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 14px 18px;
}

.return-route-item {
  border: 1px solid var(--border-color);
  border-radius: 4px;
  background: var(--bg-card-solid);
  overflow: hidden;
}

.return-route-summary {
  list-style: none;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 10px 12px;
  cursor: pointer;
  user-select: none;
  font-size: 12px;
}

.return-route-summary::-webkit-details-marker {
  display: none;
}

.return-route-summary::before {
  content: '▸';
  display: inline-block;
  flex-shrink: 0;
  color: var(--text-secondary);
  transform: rotate(0deg);
}

.return-route-item[open] > .return-route-summary::before {
  transform: rotate(90deg);
}

@media (prefers-reduced-motion: no-preference) {
  .return-route-summary::before {
    transition: transform 0.2s ease;
  }

  .return-route-item::details-content {
    transition: block-size 0.25s ease, content-visibility 0.25s allow-discrete;
  }
}

.return-route-summary:hover {
  background: var(--bg-hover);
}

.return-route-carrier-badge {
  padding: 2px 7px;
  border-radius: 3px;
  font-size: 11px;
  font-weight: 700;
  border: 1px solid var(--border-color);
  background: var(--bg-secondary);
  color: var(--text-primary);
}

.return-route-line-badge {
  font-weight: 700;
  font-size: 12.5px;
}

.return-route-detour-pill {
  padding: 1px 6px;
  border-radius: 3px;
  font-size: 10.5px;
  font-weight: 700;
  color: var(--accent-red);
  border: 1px solid color-mix(in srgb, var(--accent-red) 55%, transparent);
  background: color-mix(in srgb, var(--accent-red) 14%, transparent);
}

.return-route-as-path {
  color: var(--text-secondary);
  font-size: 11px;
  min-width: 0;
  word-break: break-word;
}

.return-route-rtt {
  margin-left: auto;
  font-size: 11.5px;
  font-weight: 700;
  color: var(--text-primary);
  white-space: nowrap;
}

.return-route-body {
  padding: 0 12px 12px;
  border-top: 1px solid var(--border-color);
}

.return-route-target {
  padding: 8px 0 6px;
  font-size: 11px;
  color: var(--text-secondary);
}

.return-route-target code {
  color: var(--text-primary);
}

.route-table-wrapper {
  overflow: auto;
  max-inline-size: 100%;
  max-block-size: min(360px, 60vh);
  container-type: inline-size;
  border: 1px solid var(--border-color);
  border-radius: 4px;
}

.route-hop-table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  font-size: 11.5px;
  text-align: left;
}

.route-hop-table thead {
  position: sticky;
  inset-block-start: 0;
  z-index: 1;
  background: var(--bg-secondary);
}

.route-hop-table th,
.route-hop-table td {
  padding: 6px 10px;
  border-bottom: 1px solid var(--border-color);
  white-space: nowrap;
}

.route-hop-table thead th {
  color: var(--text-secondary);
  font-weight: 600;
  background: var(--bg-card-solid);
}

.route-hop-table tbody tr:last-child th,
.route-hop-table tbody tr:last-child td {
  border-bottom: 0;
}

.route-hop-table tbody th {
  position: sticky;
  inset-inline-start: 0;
  background: var(--bg-card-solid);
  color: var(--text-secondary);
  font-weight: 600;
}

.hop-col-ip {
  color: var(--text-primary);
}

.hop-col-asn {
  color: var(--accent-blue);
}

.hop-col-name {
  color: var(--text-primary);
  white-space: normal;
  min-width: 140px;
}

.hop-loss-mid {
  color: var(--accent-yellow);
  font-weight: 600;
}

.hop-loss-high {
  color: var(--accent-red);
  font-weight: 700;
}

.return-route-empty {
  padding: 10px 0 4px;
  font-size: 11.5px;
  color: var(--text-secondary);
}

@container (width < 540px) {
  .route-hop-table,
  .route-hop-table thead,
  .route-hop-table tbody,
  .route-hop-table tr,
  .route-hop-table th,
  .route-hop-table td {
    display: block;
  }

  .route-hop-table thead {
    display: none;
  }

  .route-hop-table tbody tr {
    padding: 6px 8px;
    border-bottom: 1px solid var(--border-color);
  }

  .route-hop-table tbody th,
  .route-hop-table tbody td {
    position: static;
    border-bottom: 0;
    padding: 2px 4px;
    white-space: normal;
  }

  .route-hop-table tbody td::before {
    content: attr(data-label) ': ';
    color: var(--text-secondary);
    font-weight: 600;
  }
}
</style>
