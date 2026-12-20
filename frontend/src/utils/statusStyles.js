export function getInvestigationStatusTone(status) {
  switch (status) {
    case 'Escalated':
    case 'Closed - Confirmed Threat':
    case 'Confirmed Threat - Action Taken':
      return 'danger';
    case 'In Review':
    case 'Under Department Review':
    case 'Returned to Officer':
      return 'warning';
    case 'Closed - False Positive':
      return 'success';
    case 'Open':
    default:
      return 'info';
  }
}

export function getRoleLabel(role) {
  if (role === 'authority') return 'Authority Dept';
  if (role === 'analyst') return 'Cyber Officer';
  return 'Reporter';
}

export function getRoleBadgeTone(role) {
  if (role === 'authority') return 'purple';
  if (role === 'analyst') return 'info';
  return 'neutral';
}

export function getStoredUser() {
  try {
    return JSON.parse(localStorage.getItem('mailsentinel_auth_user') || 'null');
  } catch {
    return null;
  }
}

export function getStoredRole() {
  return getStoredUser()?.role || 'user';
}
