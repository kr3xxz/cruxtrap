import React from 'react';

interface Props {
  children: React.ReactNode;
  fallback?: React.ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
  errorInfo: React.ErrorInfo | null;
}

export default class ErrorBoundary extends React.Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { hasError: false, error: null, errorInfo: null };
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error, errorInfo: null };
  }

  componentDidCatch(error: Error, errorInfo: React.ErrorInfo) {
    this.setState({ errorInfo });
    console.error('ErrorBoundary caught:', error.message);
    console.error('Component stack:', errorInfo.componentStack);
  }

  render() {
    if (this.state.hasError) {
      const componentStack = this.state.errorInfo?.componentStack || '';
      if (this.props.fallback) return this.props.fallback;
      return (
        <div className="card-neon p-6">
          <div className="text-center">
            <div className="text-3xl mb-3">⚠️</div>
            <h2 className="text-lg font-semibold text-white mb-2">Something went wrong</h2>
            <p className="text-sm text-gray-400 mb-2 whitespace-pre-wrap font-mono text-[10px]">{this.state.error?.message || 'Unknown error'}</p>
            {componentStack && (
              <details className="text-left mb-3">
                <summary className="text-[10px] text-cyan-400 cursor-pointer">Component stack</summary>
                <pre className="text-[9px] text-gray-500 mt-1 max-h-[200px] overflow-auto custom-scrollbar">{componentStack}</pre>
              </details>
            )}
            <button
              onClick={() => this.setState({ hasError: false, error: null, errorInfo: null })}
              className="btn-primary text-xs px-4 py-2"
            >
              Try Again
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}