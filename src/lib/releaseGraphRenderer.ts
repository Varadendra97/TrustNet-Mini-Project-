import type { WebGLRenderer } from 'three';

export function releaseGraphRenderer(renderer: Pick<WebGLRenderer, 'forceContextLoss' | 'dispose'>): void {
  renderer.forceContextLoss();
  renderer.dispose();
}
