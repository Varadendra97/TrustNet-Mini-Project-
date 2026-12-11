export function contrastRatio(foreground: string, background: string): number {
  const luminance = (color: string) => {
    const match = /^#([\da-f]{3}|[\da-f]{6})$/i.exec(color.trim());
    if (!match) throw new Error(`Unsupported contrast-test color: ${color}`);
    const hex = match[1].length === 3 ? [...match[1]].map(character => character + character).join("") : match[1];
    const channels = [0, 2, 4].map(index => parseInt(hex.slice(index, index + 2), 16) / 255)
      .map(channel => channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4);
    return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
  };
  const light = Math.max(luminance(foreground), luminance(background));
  const dark = Math.min(luminance(foreground), luminance(background));
  return (light + 0.05) / (dark + 0.05);
}
