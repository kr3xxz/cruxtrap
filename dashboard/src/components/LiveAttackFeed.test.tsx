import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import LiveAttackFeed from './LiveAttackFeed';

describe('LiveAttackFeed', () => {
  const mockEvents = [
    { id: '1', src_ip: '1.2.3.4', honeypot: 'ssh', event_type: 'login_attempt', severity: 'high', timestamp: '2024-01-01T00:00:00', confidence: 0.9, is_anomaly: true, mitre_technique_name: 'Brute Force', mitre_tactic: 'Credential Access', risk_score: 85 },
    { id: '2', src_ip: '5.6.7.8', honeypot: 'http', event_type: 'sql_injection', severity: 'critical', timestamp: '2024-01-01T00:01:00', raw: 'SELECT * FROM users', attack_type: 'SQLi', confidence: 0.95, is_anomaly: true, mitre_technique_name: 'SQL Injection', mitre_tactic: 'Initial Access', risk_score: 95 },
  ] as any[];

  it('should render the header with LIVE badge', () => {
    render(<LiveAttackFeed events={mockEvents} wsEvents={[]} />);
    expect(screen.getByText('LIVE_ATTACK_FEED')).toBeDefined();
    expect(screen.getByText('LIVE')).toBeDefined();
  });

  it('should render event items', () => {
    render(<LiveAttackFeed events={mockEvents} wsEvents={[]} />);
    expect(screen.getByText('1.2.3.4')).toBeDefined();
    expect(screen.getByText('5.6.7.8')).toBeDefined();
  });

  it('should show event count', () => {
    render(<LiveAttackFeed events={mockEvents} wsEvents={[]} />);
    expect(screen.getByText(/EVENTS/)).toBeDefined();
  });

  it('should show severity badges', () => {
    render(<LiveAttackFeed events={mockEvents} wsEvents={[]} />);
    expect(screen.getByText('high')).toBeDefined();
    expect(screen.getByText('critical')).toBeDefined();
  });

  it('should display raw data when available', () => {
    render(<LiveAttackFeed events={mockEvents} wsEvents={[]} />);
    expect(screen.getByText('SELECT * FROM users')).toBeDefined();
  });
});
