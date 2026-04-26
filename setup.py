from setuptools import setup, find_packages

setup(
    name="intent-guard",
    version="0.1.0",
    description="Intent-Based Threat Detection for AI Agents",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="Thierno Diallo",
    author_email="thiernodcire@gmail.com",
    url="https://github.com/thiernodcire/intent-detection-matrix",
    packages=find_packages(),
    install_requires=[
        "click>=8.0",
        "pyyaml>=6.0",
    ],
    entry_points={
        "console_scripts": [
            "intent-guard=intent_guard.cli:main",
        ],
    },
    python_requires=">=3.9",
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: Scientific/Engineering :: Artificial Intelligence",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    keywords="ai-security agents threat-detection llm security intent",
)
