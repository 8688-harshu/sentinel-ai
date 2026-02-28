import yaml
import os
import re
import asyncio
import logging
from dataclasses import dataclass, field
from typing import List, Dict, Any, Callable, Union

# Configure Logging
logger = logging.getLogger("SigmaEngine")
logging.basicConfig(level=logging.INFO)

@dataclass
class SigmaMatch:
    rule_title: str
    severity: str
    tags: List[str]
    description: str
    file_path: str
    timestamp: str = field(default_factory=lambda: "")

@dataclass
class CompiledRule:
    meta: Dict[str, Any]
    matcher: Callable[[Dict[str, Any]], bool]

class SigmaEngine:
    """
    Native Sigma Rule Engine.
    Parses YAML rules and compiles them into executable Python matchers.
    """
    def __init__(self, rules_dir: str = "detection/rules"):
        self.rules_dir = rules_dir
        self.rules: List[CompiledRule] = []
        self._compiled_count = 0

    async def load_rules(self, rules_dir: str = None):
        """Loads and compiles all .yml / .yaml rules from directory."""
        target_dir = rules_dir or self.rules_dir
        if not os.path.exists(target_dir):
            logger.warning(f"Rules directory not found: {target_dir}")
            return

        self.rules = []
        for root, _, files in os.walk(target_dir):
            for file in files:
                if file.endswith(('.yml', '.yaml')):
                    path = os.path.join(root, file)
                    try:
                        with open(path, 'r', encoding='utf-8') as f:
                            # Support multi-document YAML files
                            for rule_yaml in yaml.safe_load_all(f):
                                if rule_yaml and self._validate_rule(rule_yaml):
                                    compiled = self._compile_rule(rule_yaml)
                                    if compiled:
                                        self.rules.append(compiled)
                    except Exception as e:
                        logger.error(f"Failed to load rule {file}: {e}")

        self._compiled_count = len(self.rules)
        logger.info(f"Loaded and Compiled {self._compiled_count} Sigma Rules.")

    def _validate_rule(self, rule: dict) -> bool:
        required = ['title', 'logsource', 'detection']
        return all(k in rule for k in required)

    def _compile_rule(self, rule: dict) -> CompiledRule:
        """
        Compiles the 'detection' section into a closure function.
        Handles: keywords, field maps, lists (OR), and condition logic.
        """
        detection = rule['detection']
        condition = str(detection.get('condition', '')).lower()
        
        # Parse Condition string usually looks like: "selection" or "selection1 and not selection2"
        # For simplicity in this native engine, we support basic logic.
        # Ideally, we would use a full parser, but we will support:
        # 1. Single selection
        # 2. "x or y"
        # 3. "x and y"
        # 4. "not x"
        
        # We pre-compile each named search identifer (e.g. 'selection')
        matchers = {}
        for key, value in detection.items():
            if key == 'condition': continue
            matchers[key] = self._compile_search_identifier(value)

        # Create the final matcher function
        def execute_match(event: dict) -> bool:
            # 1. Evaluate all partials
            results = {k: m(event) for k, m in matchers.items()}
            
            # 2. Evaluate Condition Logic
            # Handle keywords directly (list of strings)
            if isinstance(detection, list):
                # Just keywords
                return any(self._compile_search_identifier(detection)(event))
            
            # Simple Condition Parsing
            # Replace identifiers with boolean result
            # Sort keys by length desc to avoid substring replacement issues
            sorted_keys = sorted(results.keys(), key=len, reverse=True)
            
            cond_str = condition
            
            # Handle "1 of selection"
            if '1 of' in cond_str or 'any of' in cond_str:
                return any(results.values())
            if 'all of' in cond_str:
                return all(results.values())
                
            # Dictionary of replacements
            replacements = {}
            for k in sorted_keys:
                 res = str(results[k])
                 replacements[k.lower()] = res
            
            # Tokenize and replace exact words
            # Split by non-word chars
            tokens = re.split(r'(\b)', cond_str)
            new_tokens = []
            for t in tokens:
                if t.lower() in replacements:
                    new_tokens.append(replacements[t.lower()])
                else:
                    new_tokens.append(t)
            
            eval_expr = "".join(new_tokens)
            
            # Safety check
            allowed = set("truefalsenotandor() _")
            if not all(c.lower() in allowed for c in eval_expr if c.isalnum() or c in "()_ "):
                 # Fallback: simple ANY logic if parsing fails or too complex
                 return any(results.values())

            try:
                return eval(eval_expr, {"__builtins__": {}}, {})
            except:
                return False

        return CompiledRule(meta=rule, matcher=execute_match)

    def _compile_search_identifier(self, value: Union[Dict, List, str]) -> Callable[[Dict], bool]:
        """Compiles a specific selection content."""
        
        # Case 1: List (OR logic)
        if isinstance(value, list):
            # Check if strings (Keywords)
            if all(isinstance(x, str) for x in value):
                keywords = [k.lower() for k in value]
                def match_keywords(event):
                    # Check all values in event
                    doc_str = " ".join([str(v).lower() for v in event.values() if v])
                    return any(k in doc_str for k in keywords)
                return match_keywords
            else:
                 # Dictionary list
                 sub_matchers = [self._compile_search_identifier(x) for x in value]
                 return lambda e: any(m(e) for m in sub_matchers)

        # Case 2: Dict (Field Map - AND logic)
        if isinstance(value, dict):
            field_checks = []
            for field_key, pattern in value.items():
                parts = field_key.split('|')
                field_name = parts[0]
                modifier = parts[1] if len(parts) > 1 else 'exact'
                
                # Normalize pattern to list
                patterns = pattern if isinstance(pattern, list) else [pattern]
                
                # Capture variables in closure
                def make_check(f, ps, m):
                    def check_fn(event):
                        val = event.get(f)
                        if val is None: return False
                        val = str(val).lower()
                        
                        # Check against any pattern (OR for values)
                        for p in ps:
                            p = str(p).lower()
                            if m == 'contains':
                                if p in val: return True
                            elif m == 'startswith':
                                if val.startswith(p): return True
                            elif m == 'endswith':
                                if val.endswith(p): return True
                            elif m == 're':
                                if re.search(p, val): return True
                            else: # Exact
                                if val == p: return True
                        return False
                    return check_fn
                
                field_checks.append(make_check(field_name, patterns, modifier))
            
            return lambda e: all(c(e) for c in field_checks)

        return lambda e: False

    async def match(self, log_event: Dict[str, Any]) -> List[SigmaMatch]:
        """
        Matches a log event against all compiled rules.
        """
        matches = []
        for rule in self.rules:
            # Filter by logsource first if possible (optimization)
            # For now, naive check
            if rule.matcher(log_event):
                m = rule.meta
                matches.append(SigmaMatch(
                    rule_title=m.get('title', 'Unknown Rule'),
                    severity=m.get('level', 'low'),
                    tags=m.get('tags', []),
                    description=m.get('description', ''),
                    file_path="memory"
                ))
        return matches

    async def add_rule(self, sigma_yaml: str) -> bool:
        """Dynamically adds a rule string."""
        try:
            rule = yaml.safe_load(sigma_yaml)
            if self._validate_rule(rule):
                self.rules.append(self._compile_rule(rule))
                return True
        except:
            return False
        return False
