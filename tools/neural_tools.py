from __future__ import annotations

from typing import Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, ok, validate_count

try:
    import numpy as np

    HAS_NUMPY = True
except Exception:
    np = None  # type: ignore[assignment]
    HAS_NUMPY = False

try:
    import sklearn
    from sklearn.metrics import accuracy_score, confusion_matrix
    from sklearn.model_selection import train_test_split
    from sklearn.neural_network import MLPClassifier

    HAS_SKLEARN = True
except Exception:
    sklearn = None  # type: ignore[assignment]
    accuracy_score = None  # type: ignore[assignment]
    confusion_matrix = None  # type: ignore[assignment]
    train_test_split = None  # type: ignore[assignment]
    MLPClassifier = None  # type: ignore[assignment]
    HAS_SKLEARN = False

try:
    import torch

    HAS_TORCH = True
except Exception:
    torch = None  # type: ignore[assignment]
    HAS_TORCH = False


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "numpy": HAS_NUMPY,
        "sklearn": HAS_SKLEARN,
        "torch": HAS_TORCH,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "neural_runtime_info": True,
        "neural_activation": HAS_NUMPY,
        "neural_vector_similarity": HAS_NUMPY,
        "neural_conv2d": HAS_NUMPY,
        "neural_mlp_forward": HAS_NUMPY,
        "neural_train_mlp_classifier": HAS_SKLEARN and HAS_NUMPY,
    }


def _activation(values: "np.ndarray", name: str) -> "np.ndarray":
    if name == "relu":
        return np.maximum(values, 0.0)
    if name == "sigmoid":
        return 1.0 / (1.0 + np.exp(-values))
    if name == "tanh":
        return np.tanh(values)
    if name == "softmax":
        shifted = values - np.max(values)
        exponents = np.exp(shifted)
        return exponents / np.sum(exponents)
    if name == "gelu":
        return 0.5 * values * (1.0 + np.tanh(np.sqrt(2.0 / np.pi) * (values + 0.044715 * np.power(values, 3))))
    if name == "leaky_relu":
        return np.where(values > 0.0, values, values * 0.01)
    if name == "identity":
        return values
    raise ValueError(f"unsupported activation: {name}")


def _as_float_vector(values: List[float]) -> "np.ndarray":
    vector = np.asarray(values, dtype=float)
    if vector.ndim != 1:
        raise ValueError("expected a one-dimensional vector")
    return vector


def register_neural_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def neural_runtime_info() -> Dict[str, object]:
        """Report local neural-network related runtime availability."""
        try:
            payload: Dict[str, object] = {
                "numpy_available": HAS_NUMPY,
                "sklearn_available": HAS_SKLEARN,
                "torch_available": HAS_TORCH,
            }
            if HAS_NUMPY:
                payload["numpy_version"] = np.__version__
            if HAS_SKLEARN:
                payload["sklearn_version"] = sklearn.__version__
            if HAS_TORCH:
                payload["torch_version"] = torch.__version__
                payload["cuda_available"] = torch.cuda.is_available()
                payload["cuda_device_count"] = torch.cuda.device_count()
            return ok(payload)
        except Exception as exc:
            return err(f"neural_runtime_info failed: {exc}")

    @mcp.tool()
    def neural_activation(
        values: List[float],
        activation: Literal["relu", "sigmoid", "tanh", "softmax", "gelu", "leaky_relu"] = "relu",
    ) -> Dict[str, object]:
        """Apply a neural-network activation function to a vector."""
        try:
            if not HAS_NUMPY:
                return err("neural_activation requires numpy")
            vector = _as_float_vector(values)
            result = _activation(vector, activation)
            return ok({"activation": activation, "result": result.tolist()})
        except Exception as exc:
            return err(f"neural_activation failed: {exc}")

    @mcp.tool()
    def neural_vector_similarity(
        vector_a: List[float],
        vector_b: List[float],
        metric: Literal["cosine", "dot", "euclidean"] = "cosine",
    ) -> Dict[str, object]:
        """Compare two numeric vectors using common neural embedding metrics."""
        try:
            if not HAS_NUMPY:
                return err("neural_vector_similarity requires numpy")

            a = _as_float_vector(vector_a)
            b = _as_float_vector(vector_b)
            if a.shape != b.shape:
                return err("vector_a and vector_b must have the same length")

            if metric == "dot":
                value = float(np.dot(a, b))
            elif metric == "euclidean":
                value = float(np.linalg.norm(a - b))
            else:
                denominator = float(np.linalg.norm(a) * np.linalg.norm(b))
                value = 0.0 if denominator == 0.0 else float(np.dot(a, b) / denominator)

            return ok({"metric": metric, "value": value, "dimension": int(a.shape[0])})
        except Exception as exc:
            return err(f"neural_vector_similarity failed: {exc}")

    @mcp.tool()
    def neural_conv2d(
        input_matrix: List[List[float]],
        kernel: List[List[float]],
        stride: int = 1,
        padding: int = 0,
        bias: float = 0.0,
    ) -> Dict[str, object]:
        """Run a simple single-channel 2D convolution."""
        try:
            if not HAS_NUMPY:
                return err("neural_conv2d requires numpy")
            validate_count(stride, 1, 128)
            if padding < 0:
                return err("padding must be >= 0")

            matrix = np.asarray(input_matrix, dtype=float)
            kernel_matrix = np.asarray(kernel, dtype=float)
            if matrix.ndim != 2 or kernel_matrix.ndim != 2:
                return err("input_matrix and kernel must both be 2D")

            padded = np.pad(matrix, ((padding, padding), (padding, padding)), mode="constant")
            out_height = ((padded.shape[0] - kernel_matrix.shape[0]) // stride) + 1
            out_width = ((padded.shape[1] - kernel_matrix.shape[1]) // stride) + 1
            if out_height <= 0 or out_width <= 0:
                return err("kernel is larger than the padded input")

            result = np.zeros((out_height, out_width), dtype=float)
            for row in range(out_height):
                for column in range(out_width):
                    window = padded[
                        row * stride : row * stride + kernel_matrix.shape[0],
                        column * stride : column * stride + kernel_matrix.shape[1],
                    ]
                    result[row, column] = float(np.sum(window * kernel_matrix) + bias)

            return ok(
                {
                    "stride": stride,
                    "padding": padding,
                    "bias": bias,
                    "output_shape": list(result.shape),
                    "result": result.tolist(),
                }
            )
        except Exception as exc:
            return err(f"neural_conv2d failed: {exc}")

    @mcp.tool()
    def neural_mlp_forward(
        inputs: List[float],
        weights: List[List[List[float]]],
        biases: List[List[float]],
        hidden_activation: Literal["relu", "sigmoid", "tanh", "gelu", "leaky_relu"] = "relu",
        output_activation: Literal["identity", "relu", "sigmoid", "tanh", "softmax"] = "identity",
    ) -> Dict[str, object]:
        """Run forward inference through a user-supplied multilayer perceptron."""
        try:
            if not HAS_NUMPY:
                return err("neural_mlp_forward requires numpy")
            if len(weights) != len(biases):
                return err("weights and biases must have the same number of layers")

            current = _as_float_vector(inputs)
            layer_outputs = []

            for index, (weight_rows, bias_values) in enumerate(zip(weights, biases), start=1):
                weight_matrix = np.asarray(weight_rows, dtype=float)
                bias_vector = _as_float_vector(bias_values)
                if weight_matrix.ndim != 2:
                    return err(f"layer {index} weights must be 2D")
                if weight_matrix.shape[0] != bias_vector.shape[0]:
                    return err(f"layer {index} bias length must equal output units")
                if weight_matrix.shape[1] != current.shape[0]:
                    return err(f"layer {index} input size mismatch")

                logits = (weight_matrix @ current) + bias_vector
                activation_name = output_activation if index == len(weights) else hidden_activation
                current = _activation(logits, activation_name)
                layer_outputs.append(
                    {
                        "layer_index": index,
                        "activation": activation_name,
                        "output": current.tolist(),
                    }
                )

            return ok({"input_dimension": len(inputs), "layers": layer_outputs, "final_output": current.tolist()})
        except Exception as exc:
            return err(f"neural_mlp_forward failed: {exc}")

    @mcp.tool()
    def neural_train_mlp_classifier(
        samples: List[List[float]],
        labels: List[str],
        hidden_layers: Optional[List[int]] = None,
        test_ratio: float = 0.25,
        max_iter: int = 300,
        random_state: int = 42,
    ) -> Dict[str, object]:
        """Train a small MLP classifier on tabular data and report metrics."""
        try:
            if not (HAS_NUMPY and HAS_SKLEARN):
                return err("neural_train_mlp_classifier requires numpy and scikit-learn")
            if not samples or not labels:
                return err("samples and labels must not be empty")
            if len(samples) != len(labels):
                return err("samples and labels must have the same length")
            if not (0.0 < test_ratio < 1.0):
                return err("test_ratio must be between 0 and 1")
            validate_count(max_iter, 1, 10000)

            matrix = np.asarray(samples, dtype=float)
            if matrix.ndim != 2:
                return err("samples must be a 2D array")
            if len(set(labels)) < 2:
                return err("at least two label classes are required")

            architecture = tuple(hidden_layers or [16])
            x_train, x_test, y_train, y_test = train_test_split(
                matrix,
                labels,
                test_size=test_ratio,
                random_state=random_state,
                stratify=labels if len(set(labels)) > 1 else None,
            )

            classifier = MLPClassifier(
                hidden_layer_sizes=architecture,
                random_state=random_state,
                max_iter=max_iter,
            )
            classifier.fit(x_train, y_train)
            predictions = classifier.predict(x_test)
            accuracy = float(accuracy_score(y_test, predictions))
            matrix_labels = sorted(set(labels))
            confusion = confusion_matrix(y_test, predictions, labels=matrix_labels).tolist()

            return ok(
                {
                    "hidden_layers": list(architecture),
                    "train_samples": int(len(x_train)),
                    "test_samples": int(len(x_test)),
                    "classes": list(classifier.classes_),
                    "accuracy": accuracy,
                    "iterations": int(getattr(classifier, "n_iter_", 0)),
                    "loss": float(getattr(classifier, "loss_", 0.0)),
                    "confusion_matrix": {
                        "labels": matrix_labels,
                        "matrix": confusion,
                    },
                }
            )
        except Exception as exc:
            return err(f"neural_train_mlp_classifier failed: {exc}")
