// The multiplication sign matches the tag count rendering used by the
// stream card glow labels.
export function tagLabel(name: string, count: number | undefined): string {
    if (count === undefined || count === 1) {
        return name;
    }
    return `${name} ×${count}`;
}
