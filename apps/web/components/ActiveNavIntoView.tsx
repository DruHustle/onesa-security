"use client";

import { useEffect } from "react";

/** On narrow screens the section nav scrolls sideways; keep the current section in view. */
export function ActiveNavIntoView() {
  useEffect(() => {
    const nav = document.querySelector<HTMLElement>(".sidebar nav");
    const current = nav?.querySelector<HTMLElement>("[aria-current=page]");
    if (!nav || !current || nav.scrollWidth <= nav.clientWidth) return;
    const navBox = nav.getBoundingClientRect();
    const itemBox = current.getBoundingClientRect();
    nav.scrollLeft += itemBox.left - navBox.left - (nav.clientWidth - itemBox.width) / 2;
  }, []);
  return null;
}
