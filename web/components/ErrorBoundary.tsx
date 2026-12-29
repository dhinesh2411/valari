"use client";

import React from "react";

interface Props { children: React.ReactNode }
interface State { error: Error | null }

// ErrorBoundary keeps a render error in one page from blanking the whole app.
export default class ErrorBoundary extends React.Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo) {
    // Keep the technical detail in the console for debugging; the UI shows a
    // compact recoverable card instead of a white screen.
    console.error("UI error boundary:", error, info);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="card" role="alert">
          <h2>Something went wrong on this page</h2>
          <p className="muted small">{this.state.error.message || String(this.state.error)}</p>
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn btn-primary" onClick={() => this.setState({ error: null })}>Try again</button>
            <button className="btn btn-ghost" onClick={() => window.location.reload()}>Reload</button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
