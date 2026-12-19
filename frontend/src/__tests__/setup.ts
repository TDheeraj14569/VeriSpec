import '@testing-library/jest-dom/vitest';

if (typeof HTMLCanvasElement !== 'undefined') {
  const baseCanvas = document.createElement('canvas');
  HTMLCanvasElement.prototype.getContext = (() => {
    const target: Record<string, any> = {
      canvas: baseCanvas,
      measureText: (text: string) => ({ width: text.length * 7 }),
      createLinearGradient: () => ({ addColorStop: () => {} }),
      createRadialGradient: () => ({ addColorStop: () => {} }),
      getImageData: (_x: number, _y: number, w = 1, h = 1) => ({ data: new Uint8ClampedArray(w * h * 4) }),
      createImageData: (w = 1, h = 1) => ({ data: new Uint8ClampedArray(w * h * 4) }),
    };
    return new Proxy(target, {
      get(obj, prop: string) {
        if (prop in obj) return obj[prop];
        return () => {};
      },
      set(obj, prop: string, val) {
        obj[prop] = val;
        return true;
      },
    });
  }) as any;
}
