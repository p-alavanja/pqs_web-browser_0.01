import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Home, ShieldQuestion } from "lucide-react";
import { Link } from "wouter";

export default function NotFound() {
  return (
    <div className="grid min-h-screen w-full place-items-center bg-background px-4">
      <Card className="w-full max-w-lg border-border/60 bg-card/60 backdrop-blur-sm">
        <CardContent className="px-8 py-10 text-center">
          <div className="mb-6 flex justify-center">
            <div className="grid h-16 w-16 place-items-center rounded-full bg-primary/10">
              <ShieldQuestion className="h-8 w-8 text-primary" aria-hidden="true" />
            </div>
          </div>
          <p className="font-display text-5xl font-bold tracking-tight text-foreground">404</p>
          <h1 className="mt-2 text-xl font-semibold text-foreground">Page not found</h1>
          <p className="mx-auto mt-3 max-w-sm text-sm leading-relaxed text-muted-foreground">
            The requested page is not part of this encryption-only prototype.
          </p>
          <div className="mt-8 flex justify-center">
            <Button asChild>
              <Link href="/">
                <Home className="mr-2 h-4 w-4" />
                Open encryption prototype
              </Link>
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
