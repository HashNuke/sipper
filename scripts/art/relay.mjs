import { wordmark } from "./wordmark.mjs";

export const height = 172;
export const description = "Two pairs of fine copper traces connect the Sipper wordmark to the edges.";

export const artwork = `  <defs>
    <linearGradient id="copper" gradientUnits="userSpaceOnUse" x1="0" x2="490">
      <stop stop-color="#bf6656" stop-opacity="0"/>
      <stop offset=".43" stop-color="#e17b5d"/>
      <stop offset="1" stop-color="#ffce96"/>
    </linearGradient>
    <g id="pair" stroke="url(#copper)" stroke-width="2.8" fill="none">
      <path d="M0 39H153Q171 39 184 52L224 92Q237 105 255 105H447"/>
      <path d="M0 133H185Q203 133 216 120L256 80Q269 67 287 67H490"/>
      <circle cx="455" cy="105" r="6.5"/>
      <circle cx="497" cy="67" r="6.5" fill="#ffce96"/>
    </g>
  </defs>
  <rect width="1440" height="172" rx="20" fill="#101013"/>
  <use href="#pair"/>
  <use href="#pair" transform="translate(1440 172) rotate(180)"/>
${wordmark({ ink: "#faf6f0", dot: "#ffaf80", tilt: 0, scale: .74, center: 86 })}`;
