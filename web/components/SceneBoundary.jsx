import { Component } from 'react';

/**
 * The hero scene is decoration. If WebGL or the 3D bundle fails, the rest of the tool
 * must still work, so a failure here renders a static panel instead of blanking the page.
 */
export class SceneBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error) {
    // Useful in the console, harmless on screen.
    console.warn('3D hero unavailable, using the static panel:', error?.message ?? error);
  }

  render() {
    if (this.state.failed) return this.props.fallback ?? <div className="scene scene-fallback" />;
    return this.props.children;
  }
}

/** True when this browser can actually give us a WebGL context. */
export function supportsWebGL() {
  try {
    const canvas = document.createElement('canvas');
    return Boolean(window.WebGLRenderingContext && (canvas.getContext('webgl2') || canvas.getContext('webgl')));
  } catch {
    return false;
  }
}
