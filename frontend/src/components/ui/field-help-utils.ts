/**
 * Computes the next open state when a touch/click user taps the FieldHelp trigger.
 */
export function toggleFieldHelpOpen(currentOpen: boolean): boolean {
  return !currentOpen
}

/**
 * Resolves accessible trigger attributes for FieldHelp.
 */
export function buildFieldHelpAriaProps(label: string, open: boolean): {
  'aria-label': string
  'aria-expanded': boolean
} {
  return {
    'aria-label': label.trim() || 'Help',
    'aria-expanded': open,
  }
}
