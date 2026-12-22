const calendar = new Intl.DateTimeFormat('en-GB', {
  timeZone:'UTC', day:'numeric', month:'long', year:'numeric'
})

export function certificateDate(value) {
  const date = value && new Date(value)
  return date && Number.isFinite(date.getTime()) ? calendar.format(date) + ' (UTC)' : 'Unavailable'
}

export function remaining(days) {
  if (!Number.isInteger(days)) return 'Unavailable'
  if (days < 0) return 'Expired'
  if (days === 0) return 'Less than one day'
  return days + (days === 1 ? ' day' : ' days')
}
