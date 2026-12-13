const connectionPages = (() => {
  const PAGE_SIZE = 50;
  function params(state) {
    const p = new URLSearchParams({
      tab: state.tab,
      page: String(state.page),
      page_size: String(PAGE_SIZE),
    });
    if (state.q) p.set('q', state.q);
    if (state.proto) p.set('proto', state.proto);
    return p;
  }

  return { params, count: total => Math.max(1, Math.ceil(total / PAGE_SIZE)) };
})();
