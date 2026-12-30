import { mergeProps } from "@base-ui/react/merge-props"
import { useRender } from "@base-ui/react/use-render"
import { tv, type VariantProps } from "tailwind-variants/lite"
import { cn } from "cn"

const badgeVariants = tv({
  base: "group/badge inline-flex h-5.5 w-fit shrink-0 items-center justify-center gap-1 overflow-hidden rounded-md border px-2 py-0.5 text-[11px] font-medium leading-4 whitespace-nowrap transition-colors focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30 has-data-[icon=inline-end]:pe-1.5 has-data-[icon=inline-start]:ps-1.5 [&>svg]:pointer-events-none [&>svg]:size-3!",
  variants: {
    variant: {
      default:
        "border-transparent bg-primary text-primary-foreground [a]:hover:bg-primary/90",
      secondary:
        "border-border/70 bg-secondary text-secondary-foreground [a]:hover:bg-accent",
      destructive:
        "border-destructive/30 bg-destructive/10 text-destructive dark:bg-destructive/15 [a]:hover:bg-destructive/20",
      success:
        "border-success/30 bg-success/10 text-success dark:bg-success/15",
      warning:
        "border-warning/35 bg-warning/10 text-warning dark:bg-warning/15",
      info:
        "border-[color:var(--env-dev-border)] bg-[color:var(--env-dev-bg)] text-[color:var(--env-dev-fg)]",
      outline:
        "border-border bg-card text-foreground [a]:hover:bg-muted",
      ghost:
        "border-transparent hover:bg-muted hover:text-foreground",
      link: "border-transparent text-primary underline-offset-4 hover:underline",
    },
  },
  defaultVariants: {
    variant: "default",
  },
})

function Badge({
  className,
  variant = "default",
  render,
  ...props
}: useRender.ComponentProps<"span"> & VariantProps<typeof badgeVariants>) {
  return useRender({
    defaultTagName: "span",
    props: mergeProps<"span">(
      {
        className: cn(badgeVariants({ variant }), className),
      },
      props
    ),
    render,
    state: {
      slot: "badge",
      variant,
    },
  })
}

export { Badge, badgeVariants }
