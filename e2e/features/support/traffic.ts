import type { FlowPayload } from '../../support/flow-builder'

/**
 * Ruch normalny: `count` zwykłych połączeń HTTPS od wielu klientów do 50 serwerów.
 * Żadna reguła nie powinna się włączyć: każde źródło ma 1 połączenie i 1 port, a na jeden serwer
 * przypada najwyżej count/50 źródeł (dla 1000 flow: 20, przy progu DDoS 200).
 * `batch` przesuwa pulę adresów źródłowych, żeby kolejne paczki nie powtarzały tych samych klientów.
 */
export function normalTraffic(count = 1000, batch = 0): FlowPayload[] {
  const startMs = Date.now() - 60_000
  return Array.from({ length: count }, (_, index) => {
    const client = batch * count + index
    const start = startMs + index * 10
    return {
      source_ip: `10.${20 + Math.floor(client / 65_025)}.${Math.floor(client / 255) % 255}.${(client % 255) + 1}`,
      destination_ip: `192.168.100.${(index % 50) + 1}`,
      source_port: 49_152 + (client % 16_000),
      destination_port: 443,
      protocol: 'TCP',
      packet_count: 12,
      byte_count: 4_800,
      start_time: new Date(start).toISOString(),
      end_time: new Date(start + 5).toISOString(),
      duration_ms: 5,
      source_type: 'bdd',
      source_name: 'cucumber',
    }
  })
}
