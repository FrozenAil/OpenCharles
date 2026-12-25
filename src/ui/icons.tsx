import React from "react";

interface IconProps {
  size?: number;
  className?: string;
}

function makeIcon(paths: React.ReactNode): React.FC<IconProps> {
  const Component: React.FC<IconProps> = ({ size = 14, className }) => (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.4}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      {paths}
    </svg>
  );
  return Component;
}

export const IconRecord = ({ size = 14, className }: IconProps) => (
  <svg width={size} height={size} viewBox="0 0 16 16" className={className} aria-hidden="true">
    <circle cx="8" cy="8" r="4.5" fill="currentColor" />
  </svg>
);

export const IconPause = makeIcon(
  <>
    <rect x="4" y="3" width="3" height="10" rx="1" />
    <rect x="9" y="3" width="3" height="10" rx="1" />
  </>,
);

export const IconClear = makeIcon(
  <>
    <path d="M3 4h10M6 4V2.5h4V4M5 6.5v6M8 6.5v6M11 6.5v6M4 4l.7 9.2a1 1 0 0 0 1 .8h4.6a1 1 0 0 0 1-.8L12 4" />
  </>,
);

export const IconStructure = makeIcon(
  <>
    <path d="M3 3h4v3H3zM9 9h4v3H9zM5 6v4.5h4" />
    <path d="M9 3h4v3H9zM5 4.5h4" />
  </>,
);

export const IconSequence = makeIcon(
  <>
    <path d="M2.5 4h11M2.5 8h11M2.5 12h11" />
  </>,
);

export const IconSplitHorizontal = makeIcon(
  <>
    <rect x="2" y="2.5" width="12" height="11" rx="2" />
    <path d="M8 2.5v11" />
  </>,
);

export const IconSplitVertical = makeIcon(
  <>
    <rect x="2" y="2.5" width="12" height="11" rx="2" />
    <path d="M2 8h12" />
  </>,
);

export const IconThreePane = makeIcon(
  <>
    <rect x="2" y="2.5" width="12" height="11" rx="2" />
    <path d="M5.5 2.5v11M10 2.5v11" />
  </>,
);

export const IconLock = makeIcon(
  <>
    <rect x="3.5" y="7" width="9" height="6.5" rx="1.5" />
    <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" />
  </>,
);

export const IconUnlock = makeIcon(
  <>
    <rect x="3.5" y="7" width="9" height="6.5" rx="1.5" />
    <path d="M5.5 7V5a2.5 2.5 0 0 1 4.6-1.4" />
  </>,
);

export const IconBolt = makeIcon(<path d="M9 1.5L3.5 9H8l-1 5.5L12.5 7H8l1-5.5z" />);

export const IconSparkle = makeIcon(
  <path d="M8 1.5l1.6 4.4L14 7.5l-4.4 1.6L8 13.5l-1.6-4.4L2 7.5l4.4-1.6L8 1.5z" />,
);

export const IconMcp = makeIcon(
  <>
    <rect x="3" y="4.5" width="10" height="8" rx="2" />
    <path d="M8 2v2.5M6 8.5h.01M10 8.5h.01M6 10.5h4" />
  </>,
);

export const IconSearch = makeIcon(
  <>
    <circle cx="7" cy="7" r="4.2" />
    <path d="M10.2 10.2L13.5 13.5" />
  </>,
);

export const IconRepeat = makeIcon(
  <>
    <path d="M12.5 6.5A4.8 4.8 0 0 0 4 4.8L2.8 6" />
    <path d="M2.8 2.8V6H6" />
    <path d="M3.5 9.5A4.8 4.8 0 0 0 12 11.2l1.2-1.2" />
    <path d="M13.2 13.2V10H10" />
  </>,
);

export const IconCompose = makeIcon(
  <>
    <path d="M9.5 2.5l4 4L6 14H2v-4l7.5-7.5z" />
    <path d="M8 4l4 4" />
  </>,
);

export const IconCopy = makeIcon(
  <>
    <rect x="5" y="5" width="8.5" height="8.5" rx="1.5" />
    <path d="M3 10.5V3.5A1.5 1.5 0 0 1 4.5 2h7" />
  </>,
);

export const IconCheck = makeIcon(<path d="M3 8.5l3.2 3.2L13 4.8" />);

export const IconChevronRight = makeIcon(<path d="M6 3.5l4.5 4.5L6 12.5" />);

export const IconChevronDown = makeIcon(<path d="M3.5 6l4.5 4.5L12.5 6" />);

export const IconStar = makeIcon(
  <path d="M8 2l1.9 3.9 4.3.6-3.1 3 .7 4.3L8 11.8l-3.8 2 .7-4.3-3.1-3 4.3-.6L8 2z" />,
);

export const IconFolder = makeIcon(
  <path d="M2 4.5A1.5 1.5 0 0 1 3.5 3h3l1.5 1.8h4.5A1.5 1.5 0 0 1 14 6.3v5.7a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 12V4.5z" />,
);

export const IconClose = makeIcon(<path d="M3.5 3.5l9 9M12.5 3.5l-9 9" />);

export const IconSun = makeIcon(
  <>
    <circle cx="8" cy="8" r="2.8" />
    <path d="M8 1.8v1.5M8 12.7v1.5M1.8 8h1.5M12.7 8h1.5M3.6 3.6l1.1 1.1M11.3 11.3l1.1 1.1M12.4 3.6l-1.1 1.1M4.7 11.3l-1.1 1.1" />
  </>,
);

export const IconMoon = makeIcon(
  <path d="M12.8 9.8A5.2 5.2 0 1 1 6.2 3.2a4.1 4.1 0 0 0 6.6 6.6z" />,
);

export const IconDiff = makeIcon(
  <>
    <path d="M3 4.5h4M5 2.5v4M9 4.5h4M3 11.5h10M9 9.5h4" />
  </>,
);

export const IconShield = makeIcon(
  <path d="M8 1.8l5 2v4c0 3.2-2.1 5.4-5 6.4-2.9-1-5-3.2-5-6.4v-4l5-2z" />,
);

export const IconMobile = makeIcon(
  <>
    <rect x="4.5" y="1.8" width="7" height="12.4" rx="1.5" />
    <path d="M7.5 11.8h1" />
  </>,
);

export const IconArrowDown = makeIcon(<path d="M8 2.5v11M4 9.5l4 4 4-4" />);
