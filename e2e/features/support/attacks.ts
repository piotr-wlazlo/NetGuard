import type { FlowPayload } from '../../support/flow-builder'
import { FlowBuilder } from '../../support/flow-builder'

export function attackFlows(type: string, scale: number, source?: string, target?: string): FlowPayload[] {
  const builder = new FlowBuilder()
  if (source) builder.from(source)
  switch (type) {
    case 'PORT_SCAN':
      return builder.to(target ?? '10.0.0.5').portScan(scale)
    case 'BRUTE_FORCE':
      return builder.from(source ?? '203.0.113.9').to(target ?? '10.0.0.22').bruteForce(scale)
    case 'DDOS':
      return builder.to(target ?? '10.0.0.80').ddos(scale)
    default:
      throw new Error(`Nieznany typ ataku: ${type}`)
  }
}
