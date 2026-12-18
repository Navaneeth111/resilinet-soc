import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";

interface LoadingCardProps {
  rows?: number;
  heightClass?: string;
}

export function LoadingCard({
  rows = 4,
  heightClass = "h-4",
}: LoadingCardProps) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <Skeleton className="h-4 w-40" />
        <Skeleton className="h-3 w-56" />
      </CardHeader>
      <CardContent className="space-y-3">
        {Array.from({ length: rows }).map((_, index) => (
          <Skeleton key={index} className={`${heightClass} w-full`} />
        ))}
      </CardContent>
    </Card>
  );
}
