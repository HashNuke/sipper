import { wordmark } from "./wordmark.mjs";

export const description = "Two ringing handsets, one vermilion and one cobalt, frame the Sipper wordmark.";

// Mirror a single receiver, including its cord socket, about the center of the banner.
export const artwork = `  <defs>
    <g id="earpiece" transform="translate(46 -91) rotate(-23)">
      <rect x="-7" y="-25" width="21" height="50" rx="8" fill="#fff1d2"/>
      <rect x="-3" y="-26" width="18" height="52" rx="8"/>
      <rect x="7" y="-23" width="8" height="46" rx="4" fill="#220e2e" opacity=".48"/>
      <path d="M3-18V1" stroke="#fff1d2" stroke-opacity=".6" stroke-width="2.5" stroke-linecap="round"/>
    </g>
    <g id="handset">
      <path d="M-20 99L-32 119" stroke="#182338" stroke-width="14" stroke-linecap="round"/>
      <path d="M35-110C-27-118-50-56-50 0S-27 118 35 110L53 69C45 61 31 54 15 54C4 54-6 61-10 47C-15 30-15-30-10-47C-6-61 4-54 15-54C31-54 45-61 53-69Z"/>
      <path fill="#260d25" opacity=".28" d="M-26 0C-26-26-26-47-17-58C-10-68 5-60 21-62C31-63 39-68 47-76L53-69C45-61 31-54 15-54C4-54-6-61-10-47C-15-30-15 30-10 47C-6 61 4 54 15 54C31 54 45 61 53 69L48 79C29 59 0 74-15 58C-25 47-26 26-26 0Z"/>
      <path fill="#fff1d2" opacity=".56" d="M-43-3Q-42-99 21-104C-20-94-31-56-35-9Q-36-3-43-3Z"/>
      <use href="#earpiece"/>
      <use href="#earpiece" transform="scale(1 -1)"/>
    </g>
    <g id="phone" stroke-linecap="round">
      <path d="M-14 265C33 277 72 250 64 213C57 182 30 193 42 220C59 259 108 250 120 222C136 185 102 183 101 211C100 250 156 291 193 263" fill="none" stroke="#182338" stroke-width="10"/>
      <use href="#handset" transform="translate(278 158) rotate(24) scale(1.09)"/>
      <path d="M397 63l19-20M407 88h34M397 113l19 20" fill="none" stroke="currentColor" stroke-width="11"/>
    </g>
  </defs>
  <rect width="1440" height="320" rx="28" fill="#fff1d2"/>
  <use href="#phone" fill="#f04727" color="#f04727"/>
  <use href="#phone" fill="#284dda" color="#284dda" transform="translate(1440) scale(-1 1)"/>
${wordmark({ ink: "#182338", dot: "#f04727" })}`;
