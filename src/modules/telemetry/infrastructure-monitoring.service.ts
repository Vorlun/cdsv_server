import { Injectable } from '@nestjs/common';

@Injectable()
export class InfrastructureMonitoringService {
  private tick = 0;

  nextInfrastructureMetrics() {
    this.tick += 1;
    const cycle = this.tick;
    return {
      apiGatewayLoad: Math.round(48 + Math.sin(cycle / 5) * 12 + (cycle % 4) * 3),
      encryptionThroughput: Math.round(260 + Math.cos(cycle / 7) * 48 + (cycle % 5) * 11),
      secureTunnelActivity: Math.round(92 + Math.sin(cycle / 6) * 9),
      uploadTelemetry: Math.round(64 + Math.cos(cycle / 8) * 14 + (cycle % 3) * 5),
      heartbeat: Math.round(97 + Math.sin(cycle / 9) * 2),
    };
  }
}

