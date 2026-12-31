const german = (navigator.languages ?? [navigator.language])
    .map(l => l.slice(0, 2).toLowerCase()).find(l => l === "de" || l === "en") === "de";
location.replace(german ? "de/" : "en/");
