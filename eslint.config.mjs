import js from "@eslint/js";
import globals from "globals";

const sensitiveName = /password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|access[_-]?key|private[_-]?key|credential/i;
const secretPatterns = [
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{35}\b/,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
];

const isRecognizedSecret = (value) => secretPatterns.some((pattern) => pattern.test(value));

const noSensitiveValues = {
  meta: {
    type: "problem",
    docs: {
      description: "disallow hard-coded passwords and sensitive credentials",
    },
    schema: [],
    messages: {
      hardCodedSensitiveValue: "Do not hard-code passwords or other sensitive values.",
    },
  },
  create(context) {
    const reported = new WeakSet();

    const reportSensitiveValue = (node) => {
      if (!reported.has(node)) {
        reported.add(node);
        context.report({ node, messageId: "hardCodedSensitiveValue" });
      }
    };

    const getStringValue = (node) => {
      if (node?.type === "Literal" && typeof node.value === "string") {
        return node.value;
      }

      if (node?.type === "TemplateLiteral" && node.expressions.length === 0) {
        return node.quasis[0].value.cooked;
      }

      return null;
    };

    const getName = (node) => {
      if (node?.type === "Identifier") {
        return node.name;
      }

      if (node?.type === "MemberExpression") {
        return node.computed
          ? getName(node.property)
          : node.property.name;
      }

      if (node?.type === "Literal" && typeof node.value === "string") {
        return node.value;
      }

      return null;
    };

    const isPlaceholder = (value) =>
      /^(?:your[-_\s].*|<.*>|change(?:me| this)|example|placeholder|todo)$/i.test(value.trim());

    const checkValue = (name, valueNode) => {
      const value = getStringValue(valueNode);
      if (value === null || !value.trim() || isPlaceholder(value)) {
        return;
      }

      if (sensitiveName.test(name ?? "")) {
        reportSensitiveValue(valueNode);
      }
    };

    return {
      Literal(node) {
        if (typeof node.value === "string" && isRecognizedSecret(node.value)) {
          reportSensitiveValue(node);
        }
      },
      TemplateLiteral(node) {
        const value = node.quasis.map(({ value: part }) => part.cooked ?? part.raw).join("");
        if (isRecognizedSecret(value)) {
          reportSensitiveValue(node);
        }
      },
      VariableDeclarator(node) {
        checkValue(getName(node.id), node.init);
      },
      Property(node) {
        checkValue(getName(node.key), node.value);
      },
      AssignmentExpression(node) {
        checkValue(getName(node.left), node.right);
      },
      AssignmentPattern(node) {
        checkValue(getName(node.left), node.right);
      },
    };
  },
};

export default [
  {
    files: ["**/*.js", "**/*.mjs"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      globals: {
        ...globals.browser,
        ...globals.es2021,
      },
    },
    plugins: {
      local: {
        rules: {
          "no-sensitive-values": noSensitiveValues,
        },
      },
    },
    rules: {
      ...js.configs.recommended.rules,
      "local/no-sensitive-values": "error",
    },
  },
];
