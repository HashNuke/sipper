import { wordmark } from "./wordmark.mjs";

export const height = 192;
export const description = "Two fine loops of telephone cord lead to the Sipper wordmark.";

// A single twist in a bundle of fine strands. Each side narrows to a jack.
const strands = Array.from({ length: 28 }, (_, i) => {
  const t = i / 27;
  const n = (a, b) => Math.round(a + (b - a) * t);
  return `        <path d="M0 ${n(66, 122)}C120 ${n(64, 130)} 193 ${n(194, 125)} ${n(282, 325)} ${n(165, 105)}C${n(418, 399)} ${n(121, 93)} ${n(241, 238)} ${n(-50, 5)} ${n(195, 220)} ${n(64, 70)}C${n(158, 197)} ${n(156, 153)} 342 ${n(96, 93)} 492 96"/>`;
}).join("\n");

export const artwork = `  <defs>
    <linearGradient id="line" gradientUnits="userSpaceOnUse" x1="0" x2="492">
      <stop stop-color="#846cfa" stop-opacity=".12"/>
      <stop offset=".45" stop-color="#ae8aff"/>
      <stop offset=".7" stop-color="#79a2fc"/>
      <stop offset="1" stop-color="#75edda" stop-opacity=".24"/>
    </linearGradient>
    <g id="cable">
      <g fill="none" stroke="url(#line)" stroke-width="1.2" stroke-opacity=".72">
${strands}
      </g>
      <circle cx="501" cy="96" r="6" fill="#87e8db"/>
    </g>
  </defs>
  <rect width="1440" height="192" rx="22" fill="#0f1015"/>
  <use href="#cable"/>
  <use href="#cable" transform="translate(1440) scale(-1 1)"/>
${wordmark({ ink: "#f7f6fe", dot: "#a48bff", scale: .76, tilt: -6, center: 97 })}`;
