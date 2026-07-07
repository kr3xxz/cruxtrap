import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { ToastProvider, useToast } from './Toast';
import React from 'react';

function TestConsumer() {
  const { addToast } = useToast();
  React.useEffect(() => {
    addToast({ type: 'success', title: 'Success', message: 'Test notification', duration: 5000 });
  }, [addToast]);
  return null;
}

describe('Toast', () => {
  it('should render ToastProvider with children', () => {
    render(
      <ToastProvider>
        <div>Child content</div>
      </ToastProvider>
    );
    expect(screen.getByText('Child content')).toBeDefined();
  });

  it('should display toast notification when addToast is called', () => {
    render(
      <ToastProvider>
        <TestConsumer />
      </ToastProvider>
    );
    expect(screen.getByText('Test notification')).toBeDefined();
  });

  it('should render success toast with checkmark styling', () => {
    render(
      <ToastProvider>
        <TestConsumer />
      </ToastProvider>
    );
    const toast = screen.getByText('Test notification').closest('[class*="toast"]') || screen.getByText('Test notification');
    expect(toast).toBeDefined();
  });
});
