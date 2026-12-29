import { PrismaClient } from '@prisma/client';

// Re-export Prisma's types and enums so other packages never import @prisma/client directly.
export * from '@prisma/client';

// One client per process
export const prisma = new PrismaClient();