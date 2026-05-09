import { Injectable } from '@nestjs/common';

@Injectable()
export class AnomalyDetectionService {
  nextProbability(severity: 'critical' | 'high' | 'medium' | 'low' | 'info') {
    const baseline = severity === 'critical' ? 0.78 : severity === 'high' ? 0.58 : severity === 'medium' ? 0.34 : 0.14;
    return Number((Math.min(0.99, baseline + Math.random() * 0.18)).toFixed(2));
  }
}

