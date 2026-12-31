import "./site.scss";

for (const button of document.querySelectorAll<HTMLButtonElement>("button.copy")) {
    const label = button.textContent;
    button.addEventListener("click", async () => {
        const pre = button.parentElement!.querySelector("pre")!;
        try {
            await navigator.clipboard.writeText(pre.textContent + "\n");
            button.textContent = button.dataset.copied!;
            setTimeout(() => button.textContent = label, 2000);
        } catch {
            getSelection()?.selectAllChildren(pre); // no permission: select the text for copying by hand
        }
    });
}
