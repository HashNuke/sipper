import { wordmark } from "./wordmark.mjs";

export const height = 188;
export const description = "Twin arcs echo the circular dial of a telephone.";

// Fine circular segments rotate about the same point like the markings of a dial.
const arcs = Array.from({ length: 28 }, (_, index) => {
  const t = index / 27;
  const r = Math.round(120 + 167 * t);
  const a = 0.4 + (1 - t) * 0.83;
  const x = Math.round(Math.cos(a) * r);
  const y = Math.round(Math.sin(a) * r);
  return `      <path opacity="${(.96 - .88 * t).toFixed(2)}" d="M${x} -${y}A${r} ${r} 0 0 1 ${x} ${y}"/>`;
}).join("\n");

export const artwork = `  <defs>
    <linearGradient id="enamel" gradientUnits="userSpaceOnUse" x1="72" y1="-99" x2="196" y2="100">
      <stop stop-color="#8f9aff"/>
      <stop offset=".53" stop-color="#88f7e3"/>
      <stop offset="1" stop-color="#217f87"/>
    </linearGradient>
    <g id="rings" stroke="url(#enamel)" fill="none" stroke-width="1.85">
${arcs}
    </g>
  </defs>
  <rect width="1440" height="188" rx="20" fill="#0c1012"/>
  <use href="#rings" transform="translate(613 94) scale(-1 1)"/>
  <use href="#rings" transform="translate(827 94) scale(1 -1)"/>
${wordmark({ ink: "#f5f8fa", dot: "#8cebd7", tilt: -4, scale: .78, center: 94 })}`;
