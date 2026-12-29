import { Button as ButtonPrimitive } from "@base-ui/react/button"
import { tv, type VariantProps } from "tailwind-variants/lite"
import { cn } from "cn"

const buttonVariants = tv({
  base: "group/button inline-flex shrink-0 items-center justify-center rounded-lg border border-transparent bg-clip-padding text-sm font-medium whitespace-nowrap transition-[color,background-color,border-color,box-shadow,transform] duration-150 outline-none select-none cursor-pointer focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/35 active:not-aria-[haspopup]:translate-y-[0.5px] disabled:pointer-events-none disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-2 aria-invalid:ring-destructive/25 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  variants: {
    variant: {
      default:
        "bg-primary text-primary-foreground shadow-[inset_0_1px_0_rgba(255,255,255,0.16),0_1px_2px_rgba(12,15,22,0.1)] hover:bg-primary/90",
      outline:
        "border-border bg-card text-foreground shadow-2xs hover:bg-muted/70 hover:border-foreground/20 aria-expanded:bg-muted aria-expanded:text-foreground dark:bg-card dark:hover:bg-accent",
      secondary:
        "bg-secondary text-secondary-foreground border-border/60 hover:bg-accent aria-expanded:bg-accent",
      ghost:
        "text-foreground hover:bg-muted/80 hover:text-foreground aria-expanded:bg-muted",
      destructive:
        "bg-destructive text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.14),0_1px_2px_rgba(12,15,22,0.12)] hover:bg-destructive/90 focus-visible:border-destructive focus-visible:ring-destructive/30",
      "destructive-outline":
        "border-destructive/35 bg-destructive/8 text-destructive hover:bg-destructive/15 focus-visible:border-destructive focus-visible:ring-destructive/25",
      link: "text-primary underline-offset-4 hover:underline",
    },
    size: {
      default:
        "h-9 gap-1.5 px-3 has-data-[icon=inline-end]:pe-2.5 has-data-[icon=inline-start]:ps-2.5",
      xs: "h-7 gap-1 rounded-md px-2 text-xs in-data-[slot=button-group]:rounded-lg has-data-[icon=inline-end]:pe-1.5 has-data-[icon=inline-start]:ps-1.5 [&_svg:not([class*='size-'])]:size-3",
      sm: "h-8 gap-1.5 rounded-lg px-2.5 text-xs in-data-[slot=button-group]:rounded-lg has-data-[icon=inline-end]:pe-2 has-data-[icon=inline-start]:ps-2 [&_svg:not([class*='size-'])]:size-3.5",
      lg: "h-10 gap-2 px-4 text-sm has-data-[icon=inline-end]:pe-3 has-data-[icon=inline-start]:ps-3",
      icon: "size-9",
      "icon-xs":
        "size-7 rounded-md in-data-[slot=button-group]:rounded-lg [&_svg:not([class*='size-'])]:size-3.5",
      "icon-sm":
        "size-8 rounded-lg in-data-[slot=button-group]:rounded-lg",
      "icon-lg": "size-10",
    },
  },
  defaultVariants: {
    variant: "default",
    size: "default",
  },
})

function Button({
  className,
  variant = "default",
  size = "default",
  ...props
}: ButtonPrimitive.Props & VariantProps<typeof buttonVariants>) {
  return (
    <ButtonPrimitive
      data-slot="button"
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  )
}

export { Button, buttonVariants }
