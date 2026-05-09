import {
  ConnectedSocket,
  MessageBody,
  OnGatewayConnection,
  OnGatewayDisconnect,
  SubscribeMessage,
  WebSocketGateway,
  WebSocketServer,
} from '@nestjs/websockets';
import { Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Server, Socket } from 'socket.io';
import { Subscription } from 'rxjs';
import { TelemetryEventPayload, TelemetryService } from './telemetry.service';
import { AnomalyDetectionService } from './anomaly-detection.service';
import { InfrastructureMonitoringService } from './infrastructure-monitoring.service';

interface TelemetryAuthClaims {
  sub?: string;
}

@WebSocketGateway({
  namespace: '/telemetry',
  cors: { origin: true, credentials: false },
})
export class TelemetryGateway
  implements OnGatewayConnection, OnGatewayDisconnect, OnModuleInit, OnModuleDestroy
{
  private readonly logger = new Logger(TelemetryGateway.name);
  private streamSub?: Subscription;
  private simulationTimer?: ReturnType<typeof setInterval>;
  private simulationTick = 0;

  @WebSocketServer()
  server!: Server;

  constructor(
    private readonly jwtService: JwtService,
    private readonly telemetryService: TelemetryService,
    private readonly anomalyEngine: AnomalyDetectionService,
    private readonly infrastructureMonitoring: InfrastructureMonitoringService,
  ) {}

  onModuleInit() {
    this.streamSub = this.telemetryService.stream().subscribe((event) => {
      this.emitEvent(event);
    });
    this.startSyntheticSimulation();
  }

  onModuleDestroy() {
    if (this.simulationTimer) {
      clearInterval(this.simulationTimer);
      this.simulationTimer = undefined;
    }
  }

  handleConnection(client: Socket) {
    const token = this.resolveToken(client);
    if (!token) {
      client.disconnect(true);
      return;
    }
    try {
      const decoded = this.jwtService.verify<TelemetryAuthClaims>(token);
      const userId = decoded.sub;
      if (!userId) {
        client.disconnect(true);
        return;
      }
      client.join(`user:${userId}`);
      client.emit('telemetry:connected', { ok: true });
    } catch {
      client.disconnect(true);
    }
  }

  handleDisconnect(client: Socket) {
    this.logger.debug(`Socket disconnected: ${client.id}`);
  }

  @SubscribeMessage('telemetry:subscribe')
  handleSubscribe(
    @ConnectedSocket() client: Socket,
    @MessageBody() body: { channel?: string },
  ) {
    if (body?.channel && typeof body.channel === 'string') {
      client.join(`channel:${body.channel}`);
    }
    return { ok: true };
  }

  private resolveToken(client: Socket): string | null {
    const authToken =
      typeof client.handshake.auth?.token === 'string'
        ? client.handshake.auth.token
        : null;
    if (authToken) return authToken;
    const header = client.handshake.headers.authorization;
    if (typeof header === 'string' && header.toLowerCase().startsWith('bearer ')) {
      return header.slice(7).trim();
    }
    return null;
  }

  private emitEvent(event: TelemetryEventPayload) {
    if (event.userId) {
      this.server.to(`user:${event.userId}`).emit('telemetry:event', event);
      return;
    }
    this.server.emit('telemetry:event', event);
  }

  private startSyntheticSimulation() {
    const patterns = [
      { type: 'tls_handshake_verified', severity: 'info', source: 'TLS Relay Controller' },
      { type: 'edge_relay_authenticated', severity: 'low', source: 'Zero-Trust Edge' },
      { type: 'ftth_node_synced', severity: 'info', source: 'FTTH Node Monitor' },
      { type: 'secure_tunnel_refreshed', severity: 'low', source: 'Secure Tunnel Manager' },
      { type: 'api_gateway_integrity_verified', severity: 'info', source: 'API Gateway' },
      { type: 'cloud_vault_replication_completed', severity: 'low', source: 'Cloud Vault' },
      { type: 'zero_trust_validation_passed', severity: 'info', source: 'Identity Plane' },
      { type: 'traffic_inspection_complete', severity: 'low', source: 'Traffic Inspection' },
      { type: 'suspicious_packet_isolated', severity: 'medium', source: 'Traffic Inspection' },
      { type: 'edge_anomaly_contained', severity: 'high', source: 'Threat Engine' },
    ] as const;

    this.simulationTimer = setInterval(() => {
      this.simulationTick += 1;
      const roll = (this.simulationTick % 100) / 100;
      const profile =
        roll > 0.95
          ? patterns[9]
          : roll > 0.9
            ? patterns[4]
            : roll > 0.84
              ? patterns[0]
              : patterns[this.simulationTick % 9];
      const cycle = this.simulationTick;
      this.telemetryService.publishSynthetic({
        type: profile.type,
        severity: profile.severity,
        source: profile.source,
        message: `${profile.type.replace(/_/g, ' ')} for cloud telecom control plane`,
        metadata: {
          packetRate: Math.round(390 + Math.sin(cycle / 5) * 70 + (cycle % 6) * 12),
          encryptedTrafficRate: Number((96.2 + Math.sin(cycle / 8) * 1.1).toFixed(1)),
          packetIntegrityScore: Number((98.4 + Math.cos(cycle / 7) * 0.7).toFixed(1)),
          secureApiThroughput: Math.round(410 + Math.sin(cycle / 6) * 42),
          edgeLatencyMs: Math.round(14 + (cycle % 5) + (profile.severity === 'high' ? 5 : 0)),
          cloudRelayHealth: Math.round(98 - (profile.severity === 'high' ? 3 : 0) - (cycle % 3)),
          trafficInspectionRate: Math.round(93 + (cycle % 5)),
          anomalyProbability: this.anomalyEngine.nextProbability(profile.severity),
          ...this.infrastructureMonitoring.nextInfrastructureMetrics(),
        },
      });
    }, 1400);
  }
}

