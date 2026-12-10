from pathlib import Path

from setuptools import setup, find_packages

setup(
    name='variamos_security', 
    version='0.2.1',
    packages=find_packages(include=["variamos_security", "variamos_security.*"]),
    install_requires=[
        # PyJWT since 0.2.0, in place of python-jose, which no version fixes
        # (nor its dependency ecdsa). 2.10.1: sub and jti checked as
        # python-jose did, and the advisory of 2.10.0 fixed. The crypto
        # extra brings cryptography, which signs and reads the RS256 keys.
        'PyJWT[crypto]>=2.10.1',
        # The models use the Pydantic 2 API (model_dump)
        'pydantic>=2',
    ],
    extras_require={
        "fastapi": ["fastapi>=0.115.0"], 
    },
    author='VariaMos',  
    author_email='variamosple@gmail.com',
    description='VariaMos security commons for Python',
    long_description=Path(__file__).with_name('README.md').read_text(encoding='utf-8'),
    long_description_content_type='text/markdown',
    url='https://github.com/variamosple/variamos_security',
    project_urls={
        'Source': 'https://github.com/variamosple/variamos_security/tree/main/python',
    },
    license='MIT',
    classifiers=[
        'Programming Language :: Python :: 3',
        'Operating System :: OS Independent',
    ],
    python_requires='>=3.9',
)