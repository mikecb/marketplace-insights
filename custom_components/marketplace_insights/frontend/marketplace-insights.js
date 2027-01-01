// Adds what the code can do to the install dialog of the Marketplace, and to the
// dialog of its updates.
//
// Everything in a report comes from code nobody reviewed, so it is only ever
// added to the page as text, never as HTML.

const INSTALL_DIALOG = "dialog-marketplace-install";
const UPDATE_DIALOG = "more-info-update";
const CARD = "marketplace-insights-card";

const GROUPS = {
  network: "Network",
  system: "Your system",
  home: "Your home and Home Assistant",
  opaque: "Code that can't be checked",
};

const STYLES = `
  :host { display: block; margin-top: 16px; color: var(--primary-text-color); }
  section {
    border: 1px solid var(--divider-color);
    border-radius: var(--ha-card-border-radius, 12px);
    padding: 16px;
  }
  h3 { margin: 0; font-size: 1.1em; font-weight: 500; }
  h4 { margin: 16px 0 4px; font-size: 0.9em; font-weight: 500; color: var(--secondary-text-color); }
  p { margin: 4px 0; }
  .muted, .evidence { color: var(--secondary-text-color); font-size: 0.9em; }
  ul { margin: 4px 0; padding-inline-start: 20px; }
  li, code { overflow-wrap: anywhere; }
  details { padding: 6px 0; }
  summary { cursor: pointer; }
  code { font-family: var(--ha-font-family-code, monospace); font-size: 0.85em; }
  .evidence { margin: 6px 0 0; }
  .evidence code { display: block; }
  .package { padding-inline-start: 16px; }
  .changes {
    border-inline-start: 3px solid var(--primary-color);
    margin-top: 12px; padding-inline-start: 12px;
  }
  .changes h4 { margin-top: 0; color: var(--primary-text-color); }
  a { color: var(--primary-color); }
  button {
    font: inherit; color: var(--primary-color); background: none;
    border: 0; padding: 4px 0; cursor: pointer;
  }
`;

const el = (tag, props = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== undefined));
  return node;
};

const callWS = (message) =>
  document.querySelector("home-assistant").hass.callWS(message);

const plural = (count, one, many) => `${count} ${count === 1 ? one : many}`;

class MarketplaceInsightsCard extends HTMLElement {
  constructor() {
    super();
    this._body = el("section", { ariaLive: "polite" });
    this.attachShadow({ mode: "open" }).append(
      el("style", { textContent: STYLES }),
      this._body
    );
  }

  // The target is the repository_id, or the entity_id of its update
  show(target, version) {
    const key = `${Object.values(target)}@${version}`;
    if (this._key === key) {
      return;
    }
    this._key = key;
    this._load(key, target, version);
  }

  async _load(key, target, version) {
    this._render(
      el("p", { className: "muted", textContent: `Checking the code of ${version}…` })
    );
    let content;
    try {
      const report = await callWS({
        type: "marketplace_insights/analyze",
        ...target,
        version,
      });
      content = this._report(report);
    } catch (err) {
      content = [
        el("p", {
          textContent: `This version was not checked: ${err?.message || "unknown error"}.`,
        }),
        el("button", {
          type: "button",
          textContent: "Try again",
          onclick: () => this._load(key, target, version),
        }),
      ];
    }
    // Another version can be picked in the meantime
    if (this._key === key) {
      this._render(...content);
    }
  }

  _render(...content) {
    this._body.replaceChildren(
      el("h3", { textContent: "What this code can do" }),
      ...content
    );
  }

  _report(report) {
    const nodes = [];
    const groups = Object.groupBy(report.findings, (finding) => finding.group);

    for (const [group, title] of Object.entries(GROUPS)) {
      const items = (groups[group] || []).map((finding) =>
        this._finding(finding, report.source_url)
      );
      if (group === "network" && report.hosts.length) {
        items.unshift(this._hosts(report));
      }
      if (items.length) {
        nodes.push(el("h4", { textContent: title }), ...items);
      }
    }
    if (!nodes.length) {
      nodes.push(
        el("p", { textContent: "None of the things this check looks for were found." })
      );
    }
    const changes = report.installed ? this._changes(report.installed) : undefined;
    if (changes) {
      nodes.unshift(changes.node);
    }
    if (report.requirements.length) {
      const packages = el("div");
      nodes.push(
        el("h4", { textContent: "Python packages it installs" }),
        packages
      );
      this._loadPackages(packages, report.requirements, changes);
    } else {
      changes?.done();
    }
    nodes.push(this._limits(report));
    return nodes;
  }

  _hosts({ hosts, iot_class: iotClass, source_url: sourceUrl }) {
    const claimsLocal = iotClass?.startsWith("local_");
    return el(
      "details",
      {},
      el("summary", {
        textContent: `Names ${plural(hosts.length, "internet address", "internet addresses")}`,
      }),
      el("p", {
        className: "muted",
        textContent:
          "It may connect to these, or only link to them." +
          (claimsLocal ? " The project describes itself as working locally." : ""),
      }),
      el(
        "ul",
        {},
        ...hosts.map(({ host, evidence }) =>
          el("li", {}, `${host} `, this._place(evidence, sourceUrl))
        )
      )
    );
  }

  // What an update adds. Packages come in later, so it can't tell that there
  // is nothing new until done is called.
  _changes({ version, changes }) {
    const list = el("ul");
    const status = el("p", { className: "muted", textContent: "Comparing…" });
    const node = el(
      "div",
      { className: "changes" },
      el("h4", { textContent: `New compared with ${version}, which you have now` }),
      list,
      status
    );
    const add = (textContent) => list.append(el("li", { textContent }));
    const addAll = (found, prefix = "") => {
      found.findings.forEach((title) => add(prefix + title));
      if (found.hosts.length) {
        add(
          `${prefix}Names ${plural(found.hosts.length, "new internet address", "new internet addresses")}: ${found.hosts.join(", ")}`
        );
      }
    };
    if (changes) {
      addAll(changes);
      changes.url_requirements.forEach((item) =>
        add(`Installs software from outside PyPI: ${item}`)
      );
    }
    return {
      node,
      add,
      addAll,
      done: (incomplete = false) => {
        if (!changes) {
          status.textContent = "The version you have now could not be compared.";
        } else if (incomplete) {
          status.textContent = "Not everything could be compared.";
        } else if (list.children.length) {
          status.remove();
        } else {
          status.textContent = "Nothing new was found.";
        }
      },
    };
  }

  async _loadPackages(container, requirements, changes) {
    container.replaceChildren(
      el("p", {
        className: "muted",
        textContent: `Checking ${plural(requirements.length, "package", "packages")} and what they need…`,
      })
    );
    let packages;
    try {
      packages = await callWS({
        type: "marketplace_insights/packages",
        requirements: requirements.map(({ requirement }) => requirement),
        compare: changes !== undefined,
      });
    } catch (err) {
      container.replaceChildren(
        el("p", {
          textContent: `The packages were not checked: ${err?.message || "unknown error"}.`,
        }),
        el("ul", {}, ...requirements.map(({ requirement }) => el("li", { textContent: requirement })))
      );
      changes?.done(true);
      return;
    }

    const byStatus = Object.groupBy(packages, ({ status }) => status);
    const { checked = [], unchecked = [], built_in: builtIn = [] } = byStatus;
    container.replaceChildren(
      ...checked.map((item) => this._package(item)),
      ...unchecked.map((item) =>
        el("p", { textContent: `${item.name} was not checked: ${item.reason}.` })
      ),
      ...(builtIn.length
        ? [
            el("p", {
              className: "muted",
              textContent: `Home Assistant already uses: ${builtIn.map(({ name }) => name).join(", ")}.`,
            }),
          ]
        : [])
    );

    if (changes) {
      let incomplete = unchecked.length > 0;
      for (const item of [...checked, ...unchecked]) {
        if (item.is_new) {
          changes.add(
            `Installs another Python package: ${[item.name, item.version].filter(Boolean).join(" ")}`
          );
        } else if (item.previous?.changes) {
          changes.addAll(item.previous.changes, `${item.name} ${item.version}: `);
        } else if (item.previous) {
          incomplete = true;
        }
      }
      changes.done(incomplete);
    }
  }

  _package(item) {
    const count = item.findings.length + (item.hosts.length ? 1 : 0);
    const about = [
      item.required_by ? `Needed by ${item.required_by}.` : undefined,
      item.runs_on_install ? "Its own build script runs when it is installed." : undefined,
      item.unread.length
        ? `${plural(item.unread.length, "file", "files")} could not be read.`
        : undefined,
      count ? undefined : "None of the things this check looks for were found.",
    ].filter(Boolean);
    return el(
      "details",
      {},
      el("summary", {
        textContent: `${item.name} ${item.version}${count ? ` (${plural(count, "finding", "findings")})` : ""}`,
      }),
      el(
        "div",
        { className: "package" },
        about.length
          ? el("p", { className: "muted", textContent: about.join(" ") })
          : undefined,
        item.hosts.length ? this._hosts({ hosts: item.hosts }) : undefined,
        ...item.findings.map((finding) => this._finding(finding)),
        el("a", {
          textContent: "View on PyPI",
          href: `https://pypi.org/project/${encodeURIComponent(item.name)}/${encodeURIComponent(item.version)}/`,
          target: "_blank",
          rel: "noreferrer noopener",
        })
      )
    );
  }

  _finding(finding, sourceUrl) {
    const more = finding.count - finding.evidence.length;
    return el(
      "details",
      {},
      el("summary", { textContent: finding.title }),
      el("p", { className: "muted", textContent: finding.description }),
      ...finding.evidence.map((evidence) =>
        el(
          "div",
          { className: "evidence" },
          this._place(evidence, sourceUrl),
          el("code", { textContent: evidence.snippet })
        )
      ),
      more > 0
        ? el("p", {
            className: "muted",
            textContent: `And ${plural(more, "more place", "more places")}.`,
          })
        : undefined
    );
  }

  _place({ file, line }, sourceUrl) {
    const textContent = line ? `${file}:${line}` : file;
    if (!sourceUrl) {
      return el("span", { className: "muted", textContent });
    }
    const path = file.split("/").map(encodeURIComponent).join("/");
    return el("a", {
      textContent,
      href: `${sourceUrl}/${path}${line ? `#L${line}` : ""}`,
      target: "_blank",
      rel: "noreferrer noopener",
    });
  }

  _limits(report) {
    return el(
      "div",
      { className: "muted" },
      el("h4", { textContent: "About this check" }),
      el("p", {
        textContent:
          `${plural(report.files_read, "file was", "files were")} read automatically, nobody reviewed them. ` +
          "Code can hide what it does, so this can't tell you that a project is safe.",
      }),
      ...report.notes.map((note) => el("p", { textContent: `${note}.` })),
      report.unread.length
        ? el("p", {
            textContent: `Could not be read: ${report.unread.map(({ file }) => file).join(", ")}.`,
          })
        : undefined
    );
  }
}

const showCard = (container, target, version) => {
  let card = container.querySelector(CARD);
  if (!card) {
    card = document.createElement(CARD);
    container.append(card);
  }
  card.show(target, version);
};

const extendInstallDialog = (dialog) => {
  const repository = dialog._repository;
  const content = dialog.renderRoot?.querySelector(".content");
  const version = dialog._selectedVersion || repository?.available_version;
  if (repository?.id && content && version) {
    showCard(content, { repository_id: repository.id }, version);
  }
};

const extendUpdateDialog = (dialog) => {
  const summary = dialog.renderRoot?.querySelector(".summary");
  const { entity_id: entityId, state, attributes } = dialog.stateObj || {};
  if (!summary || dialog._entityEntry?.platform !== "marketplace") {
    summary?.querySelector(CARD)?.remove();
    return;
  }
  // Without an update there is nothing to decide, a skipped one can still be installed
  if (state === "on" || attributes.skipped_version) {
    showCard(summary, { entity_id: entityId }, attributes.latest_version);
  } else {
    summary.querySelector(CARD)?.remove();
  }
};

// The dialogs are private to the frontend. When they change, this does nothing
// and they work as they did.
const extend = async (name, update) => {
  const { prototype } = await customElements.whenDefined(name);
  const { updated } = prototype;
  prototype.updated = function (...args) {
    updated?.apply(this, args);
    try {
      update(this);
    } catch (err) {
      console.warn("Marketplace Insights could not extend a dialog", err);
    }
  };
};

if (!customElements.get(CARD)) {
  customElements.define(CARD, MarketplaceInsightsCard);
  extend(INSTALL_DIALOG, extendInstallDialog);
  extend(UPDATE_DIALOG, extendUpdateDialog);
}
