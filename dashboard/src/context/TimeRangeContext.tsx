import React, { createContext, useContext, useState, useCallback } from 'react';

export type TimeRangePreset = '1h' | '6h' | '24h' | '7d' | 'custom';

export interface TimeRange {
  preset: TimeRangePreset;
  start: Date;
  end: Date;
  label: string;
}

interface TimeRangeContextValue {
  range: TimeRange;
  setPreset: (preset: TimeRangePreset) => void;
  setCustom: (start: Date, end: Date) => void;
}

export function timeRangeMs(range: TimeRange): number {
  return range.end.getTime() - range.start.getTime();
}

const presets: Record<TimeRangePreset, { label: string; hours: number }> = {
  '1h': { label: 'Last Hour', hours: 1 },
  '6h': { label: 'Last 6 Hours', hours: 6 },
  '24h': { label: 'Last 24 Hours', hours: 24 },
  '7d': { label: 'Last 7 Days', hours: 168 },
  'custom': { label: 'Custom', hours: 24 },
};

function calcRange(preset: TimeRangePreset): TimeRange {
  const end = new Date();
  const start = new Date(end.getTime() - presets[preset].hours * 60 * 60 * 1000);
  return { preset, start, end, label: presets[preset].label };
}

const TimeRangeContext = createContext<TimeRangeContextValue | null>(null);

export function TimeRangeProvider({ children }: { children: React.ReactNode }) {
  const [range, setRange] = useState<TimeRange>(() => calcRange('24h'));

  const setPreset = useCallback((preset: TimeRangePreset) => {
    setRange(calcRange(preset));
  }, []);

  const setCustom = useCallback((start: Date, end: Date) => {
    setRange({ preset: 'custom', start, end, label: 'Custom' });
  }, []);

  const rangeMs = range.end.getTime() - range.start.getTime();

  return (
    <TimeRangeContext.Provider value={{ range, setPreset, setCustom }}>
      {children}
    </TimeRangeContext.Provider>
  );
}

export function useTimeRange() {
  const ctx = useContext(TimeRangeContext);
  if (!ctx) throw new Error('useTimeRange must be used within TimeRangeProvider');
  return ctx;
}

export function timeRangeParams(range: TimeRange): Record<string, string> {
  return {
    start_time: range.start.toISOString(),
    end_time: range.end.toISOString(),
  };
}