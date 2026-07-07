import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import TopAttackers from './TopAttackers';
import { ToastProvider } from './Toast';
import React from 'react';

vi.mock('../api/client', () => ({
  api: {
    blockIP: vi.fn().mockResolvedValue({ status: 'blocked' }),
  },
}));

function Wrapper({ children }: { children: React.ReactNode }) {
  return <ToastProvider>{children}</ToastProvider>;
}

describe('TopAttackers', () => {
  const mockAttackers = [
    { ip: '1.2.3.4', count: 150, country: 'CN', attack_types: ['brute_force', 'port_scan'], first_seen: '2024-01-01T00:00:00', last_seen: '2024-06-01T00:00:00', is_tor: true, is_scanner: false, last_attack: '2024-06-01T00:00:00' },
    { ip: '5.6.7.8', count: 80, country: 'RU', attack_types: ['sql_injection'], first_seen: '2024-02-01T00:00:00', last_seen: '2024-05-01T00:00:00', is_tor: false, is_scanner: true, last_attack: '2024-05-01T00:00:00' },
  ] as any[];

  it('should render attacker rows', () => {
    render(<Wrapper><TopAttackers attackers={mockAttackers} /></Wrapper>);
    expect(screen.getByText('1.2.3.4')).toBeDefined();
    expect(screen.getByText('5.6.7.8')).toBeDefined();
  });

  it('should show attack counts', () => {
    render(<Wrapper><TopAttackers attackers={mockAttackers} /></Wrapper>);
    expect(screen.getByText('150')).toBeDefined();
    expect(screen.getByText('80')).toBeDefined();
  });

  it('should show country badges', () => {
    render(<Wrapper><TopAttackers attackers={mockAttackers} /></Wrapper>);
    const cnBadges = screen.getAllByText('CN');
    expect(cnBadges.length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('RU')).toBeDefined();
  });

  it('should show TOR badge for Tor IPs', () => {
    render(<Wrapper><TopAttackers attackers={mockAttackers} /></Wrapper>);
    expect(screen.getByText('TOR')).toBeDefined();
  });

  it('should render empty state when no attackers', () => {
    render(<Wrapper><TopAttackers attackers={[]} /></Wrapper>);
    expect(screen.getByText(/no attackers recorded/i)).toBeDefined();
  });
});
