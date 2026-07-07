import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import StatsCards from './StatsCards';

describe('StatsCards', () => {
  const mockSummary = {
    total_attacks: 1500,
    unique_ips: 342,
    top_attack_type: 'brute_force',
    active_honeypots: 8,
    attacks_last_hour: 45,
    high_severity_count: 89,
    unique_countries: 23,
  };

  it('should render all stat cards when summary is provided', () => {
    const { container } = render(<StatsCards summary={mockSummary} />);
    expect(container.querySelectorAll('.card-neon').length).toBe(6);
  });

  it('should display total attacks count', () => {
    render(<StatsCards summary={mockSummary} />);
    expect(screen.getByText('TOTAL_ATTACKS')).toBeDefined();
  });

  it('should display top attack type as text', () => {
    render(<StatsCards summary={mockSummary} />);
    expect(screen.getByText('brute_force')).toBeDefined();
  });

  it('should return null when summary is null', () => {
    const { container } = render(<StatsCards summary={null} />);
    expect(container.innerHTML).toBe('');
  });

  it('should render all expected labels', () => {
    render(<StatsCards summary={mockSummary} />);
    const labels = ['TOTAL_ATTACKS', 'UNIQUE_IPS', 'TOP_ATTACK', 'ACTIVE_HONEYPOTS', 'LAST_HOUR_VOL', 'COUNTRIES'];
    labels.forEach(label => {
      expect(screen.getByText(label)).toBeDefined();
    });
  });
});
