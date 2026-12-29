export const chinese = /^zh(?:-|_|$)/i.test(document.documentElement.lang || navigator.language || '')
export const tr = (zh, en) => chinese ? zh : en
