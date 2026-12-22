// Runs before the app, so a reload in the dark theme does not flash light.
// The same rule as components/providers/theme-provider.tsx.
(function () {
  try {
    var stored = localStorage.getItem("theme");
    var dark =
      stored === "dark" ||
      (stored !== "light" &&
        window.matchMedia("(prefers-color-scheme: dark)").matches);
    var root = document.documentElement;
    root.classList.add(dark ? "dark" : "light");
    root.style.colorScheme = dark ? "dark" : "light";
  } catch {
    // Storage is switched off: the app applies the theme when it loads.
  }
})();
