import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import HoneypotStatus from './HoneypotStatus';

describe('HoneypotStatus', () => {
  const mockHoneypots = [
    { name: 'ssh', status: 'active', attack_count: 500, top_ip: '1.2.3.4' },
    { name: 'http', status: 'active', attack_count: 300, top_ip: '5.6.7.8' },
  ] as any[];

  it('should render all honeypots', () => {
    render(<HoneypotStatus honeypots={mockHoneypots} />);
    expect(screen.getByText('ssh')).toBeDefined();
    expect(screen.getByText('http')).toBeDefined();
  });

  it('should show attack counts', () => {
    render(<HoneypotStatus honeypots={mockHoneypots} />);
    expect(screen.getByText('500')).toBeDefined();
    expect(screen.getByText('300')).toBeDefined();
  });

  it('should show top attacker IP when available', () => {
    render(<HoneypotStatus honeypots={mockHoneypots} />);
    expect(screen.getByTitle('1.2.3.4')).toBeDefined();
  });

  it('should render MiniBar components for each honeypot', () => {
    const { container } = render(<HoneypotStatus honeypots={mockHoneypots} />);
    const bars = container.querySelectorAll('.rounded-full.overflow-hidden');
    expect(bars.length).toBe(mockHoneypots.length);
  });
});
